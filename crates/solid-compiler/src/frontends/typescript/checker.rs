#[path = "net_builtins.rs"]
mod net_builtins;

use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::frontends::typescript::any_check::reject_explicit_any;
use crate::frontends::typescript::resolver::{source_type_for_path, ModuleId, ProjectGraph};
use crate::ir::*;
use crate::types::{
    align_up, ClassId, EnumId, EnumKind, FieldLayout, FnParam, FnSig, FuncId, GlobalId, IrType,
    LiteralType, ObjectField, ObjectType, UnionRepr,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_span::GetSpan;
use std::collections::{BTreeMap, HashMap, HashSet};

pub fn check_and_lower(graph: &ProjectGraph) -> CompilerResult<IrProgram> {
    let allocator = Allocator::default();
    let mut programs: Vec<Program<'_>> = Vec::with_capacity(graph.modules.len());

    for m in &graph.modules {
        let st = source_type_for_path(&m.path);
        let ret = Parser::new(&allocator, &m.source, st).parse();
        if let Some(err) = ret.diagnostics.first() {
            let offset = err
                .labels
                .first()
                .map(|l| l.offset() as u32)
                .unwrap_or(0);
            return Err(CompilerError::Parse {
                loc: SourceLoc::from_offset(&m.path, &m.source, offset),
                message: err.to_string(),
            });
        }
        // Strictly reject explicit `any` across every loaded module (including .d.ts)!
        reject_explicit_any(&ret.program, &m.path, &m.source)?;
        programs.push(ret.program);
    }

    let mut checker = TsChecker::new(graph, &programs);
    checker.run()
}

// ============================================================================
// Symbol & Declaration Tables
// ============================================================================

#[derive(Clone)]
enum TypeDecl<'a> {
    Alias(&'a TSTypeAliasDeclaration<'a>),
    Interfaces(Vec<&'a TSInterfaceDeclaration<'a>>),
    Class(ClassId),
    Enum(EnumId),
}

#[derive(Clone)]
enum ImportTarget {
    Named { module: ModuleId, export_name: String },
    Namespace(ModuleId),
}

#[derive(Clone)]
enum ExportTarget {
    Local(String),
    DefaultExpr,
    ReExport { module: ModuleId, export_name: String },
    ReExportNamespace(ModuleId),
}

#[derive(Clone)]
enum ValueBinding {
    Local(u32, IrType),
    Global(GlobalId, IrType),
    Function(FuncId, FnSig),
    GenericFunction(ModuleId, String),
    Class(ClassId),
    Enum(EnumId),
    Namespace(ModuleId),
    Capture {
        env_local: u32,
        offset: u32,
        ty: IrType,
    },
}

struct EnumInfo {
    #[allow(dead_code)]
    id: EnumId,
    name: String,
    kind: EnumKind,
    num_members: HashMap<String, f64>,
    str_members: HashMap<String, String>,
}

struct ClassMeta<'a> {
    id: ClassId,
    module: ModuleId,
    name: String,
    ast: &'a Class<'a>,
    parent: Option<ClassId>,
    fields: Vec<FieldLayout>,
    field_inits: Vec<(String, u32, IrType, Option<&'a Expression<'a>>)>,
    total_size: u32,
    constructor: Option<FuncId>,
    ctor_params: Vec<FnParam>,
    methods: HashMap<String, (FuncId, FnSig)>,
    static_fields: HashMap<String, (GlobalId, IrType)>,
    static_methods: HashMap<String, (FuncId, FnSig)>,
    getters: HashMap<String, (FuncId, IrType)>,
}

struct ModuleTable<'a> {
    imports: HashMap<String, ImportTarget>,
    exports: HashMap<String, ExportTarget>,
    export_stars: Vec<ModuleId>,
    type_decls: HashMap<String, TypeDecl<'a>>,
    fn_asts: HashMap<String, &'a Function<'a>>,
    fn_ids: HashMap<String, (FuncId, FnSig)>,
    globals: HashMap<String, (GlobalId, IrType, bool)>,
    classes: HashMap<String, ClassId>,
    enums: HashMap<String, EnumId>,
    default_export_expr: Option<&'a Expression<'a>>,
    default_export_global: Option<(GlobalId, IrType)>,
}

impl<'a> ModuleTable<'a> {
    fn new() -> Self {
        Self {
            imports: HashMap::new(),
            exports: HashMap::new(),
            export_stars: Vec::new(),
            type_decls: HashMap::new(),
            fn_asts: HashMap::new(),
            fn_ids: HashMap::new(),
            globals: HashMap::new(),
            classes: HashMap::new(),
            enums: HashMap::new(),
            default_export_expr: None,
            default_export_global: None,
        }
    }
}

struct FnScope {
    locals: Vec<(String, IrType)>,
    scopes: Vec<HashMap<String, ValueBinding>>,
    param_count: u32,
    ret_ty: Option<IrType>,
    inferred_rets: Vec<IrType>,
    /// Variables captured from enclosing function scopes (only for nested closures)
    captures: Vec<(String, IrType, ValueBinding)>,
    capture_map: HashMap<String, (u32, IrType)>,
    env_local: Option<u32>,
    this_class: Option<ClassId>,
}

impl FnScope {
    fn new(param_count: u32, ret_ty: Option<IrType>, this_class: Option<ClassId>) -> Self {
        Self {
            locals: Vec::new(),
            scopes: vec![HashMap::new()],
            param_count,
            ret_ty,
            inferred_rets: Vec::new(),
            captures: Vec::new(),
            capture_map: HashMap::new(),
            env_local: None,
            this_class,
        }
    }

    fn alloc_local(&mut self, name: &str, ty: IrType) -> u32 {
        let idx = self.param_count + self.locals.len() as u32;
        self.locals.push((name.to_string(), ty));
        idx
    }

    fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
    }

    fn define(&mut self, name: String, binding: ValueBinding) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name, binding);
        }
    }

    fn lookup(&self, name: &str) -> Option<ValueBinding> {
        for sc in self.scopes.iter().rev() {
            if let Some(b) = sc.get(name) {
                return Some(b.clone());
            }
        }
        None
    }
}

// ============================================================================
// Main TypeScript Checker & IR Lowerer
// ============================================================================

struct TsChecker<'a> {
    graph: &'a ProjectGraph,
    programs: &'a [Program<'a>],
    mod_tables: Vec<ModuleTable<'a>>,

    globals: Vec<IrGlobal>,
    enums: Vec<EnumInfo>,
    classes: Vec<ClassMeta<'a>>,
    functions: Vec<IrFunction>,
    init_stmts: Vec<IrStmt>,
    wasi_usage: WasiUsage,

    /// Memoized generic function monomorphizations: `(module, name, type_args_key) -> (FuncId, FnSig)`
    mono_cache: HashMap<(ModuleId, String, String), (FuncId, FnSig)>,
    /// Wrapper closures for top-level functions passed as first-class callbacks: `FuncId -> wrapper FuncId`
    fn_wrapper_cache: HashMap<FuncId, FuncId>,
    /// Guard against infinite type-alias recursion
    type_resolving: HashSet<(ModuleId, String)>,

    /// Current module & function scope stack
    cur_module: ModuleId,
    fn_stack: Vec<FnScope>,
    init_temp_counter: u32,
    /// Active type parameter substitution map (for generic functions/interfaces/aliases)
    type_params: BTreeMap<String, IrType>,
}

impl<'a> TsChecker<'a> {
    fn new(graph: &'a ProjectGraph, programs: &'a [Program<'a>]) -> Self {
        let mod_tables = (0..graph.modules.len())
            .map(|_| ModuleTable::new())
            .collect();
        Self {
            graph,
            programs,
            mod_tables,
            globals: Vec::new(),
            enums: Vec::new(),
            classes: Vec::new(),
            functions: Vec::new(),
            init_stmts: Vec::new(),
            wasi_usage: WasiUsage::default(),
            mono_cache: HashMap::new(),
            fn_wrapper_cache: HashMap::new(),
            type_resolving: HashSet::new(),
            cur_module: graph.entry_module,
            fn_stack: Vec::new(),
            init_temp_counter: 0,
            type_params: BTreeMap::new(),
        }
    }

    fn loc(&self, module: ModuleId, offset: u32) -> SourceLoc {
        let m = &self.graph.modules[module];
        SourceLoc::from_offset(&m.path, &m.source, offset)
    }

    fn err_type(&self, offset: u32, msg: impl Into<String>) -> CompilerError {
        CompilerError::Type {
            loc: self.loc(self.cur_module, offset),
            message: msg.into(),
        }
    }

    fn err_any(&self, offset: u32, detail: impl Into<String>) -> CompilerError {
        CompilerError::AnyNotSupported {
            loc: self.loc(self.cur_module, offset),
            detail: detail.into(),
        }
    }

    fn is_subclass(&self, sub: ClassId, sup: ClassId) -> bool {
        let mut cur = Some(sub);
        let mut depth = 0;
        while let Some(c) = cur {
            if c == sup {
                return true;
            }
            cur = self.classes.get(c).and_then(|cm| cm.parent);
            depth += 1;
            if depth > 64 {
                break;
            }
        }
        false
    }

    fn all_subclasses(&self, root: ClassId) -> Vec<u32> {
        self.classes
            .iter()
            .filter(|c| self.is_subclass(c.id, root))
            .map(|c| c.id as u32)
            .collect()
    }

    fn run(&mut self) -> CompilerResult<IrProgram> {
        // Pass 1: Collect imports, exports, type decls, enums, classes, function ASTs across ALL modules.
        for mid in 0..self.graph.modules.len() {
            self.collect_module_decls(mid)?;
        }

        // Pass 2: Resolve class inheritance & compute class layouts + method signatures.
        self.resolve_all_classes()?;

        // Pass 3: Resolve signatures for all non-generic top-level functions across all modules.
        for mid in 0..self.graph.modules.len() {
            if self.graph.modules[mid].is_dts {
                continue;
            }
            self.resolve_module_fn_sigs(mid)?;
        }

        // Pass 4: Lower modules in topological dependency order (top-level init + function/class bodies).
        let order = self.graph.topo_order.clone();
        for mid in order {
            if self.graph.modules[mid].is_dts {
                continue;
            }
            self.lower_module(mid)?;
        }

        // Pass 5: Identify `main()` and exported typed functions on the entry module.
        let entry = self.graph.entry_module;
        let mut main_func = None;
        let mut exports = Vec::new();

        // Check `export function main()` or top-level `function main()`
        if let Some((fid, sig)) = self.mod_tables[entry].fn_ids.get("main").cloned() {
            if sig.params.is_empty() {
                main_func = Some(fid);
            }
        }

        // Collect all exported non-generic functions of entry module for Component Model exports
        let export_entries: Vec<(String, ExportTarget)> = self.mod_tables[entry]
            .exports
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (exp_name, _) in export_entries {
            if let Some((target_mod, local_name)) =
                self.resolve_export_origin(entry, &exp_name, &mut HashSet::new())
            {
                if let Some((fid, sig)) = self.mod_tables[target_mod].fn_ids.get(&local_name) {
                    exports.push(IrExport {
                        name: exp_name.clone(),
                        func_id: *fid,
                        sig: sig.clone(),
                    });
                }
            }
        }

        let ir_classes: Vec<IrClass> = self
            .classes
            .iter()
            .map(|c| IrClass {
                id: c.id,
                name: c.name.clone(),
                parent: c.parent,
                fields: c.fields.clone(),
                total_size: c.total_size,
                constructor: c.constructor,
                methods: c
                    .methods
                    .iter()
                    .map(|(k, (fid, _))| (k.clone(), *fid))
                    .collect(),
            })
            .collect();

        let mut prog = IrProgram {
            globals: self.globals.clone(),
            classes: ir_classes,
            functions: self.functions.clone(),
            init_stmts: self.init_stmts.clone(),
            main_func,
            exports,
            wasi_usage: self.wasi_usage.clone(),
        };
        if prog.find_http_handler().is_some() {
            prog.wasi_usage.http_handler = true;
        }
        Ok(prog)
    }

    // ========================================================================
    // Pass 1: Module Declaration & Import/Export Collection
    // ========================================================================

    fn collect_module_decls(&mut self, mid: ModuleId) -> CompilerResult<()> {
        self.cur_module = mid;
        let prog = &self.programs[mid];
        for stmt in &prog.body {
            match stmt {
                Statement::ImportDeclaration(imp) => {
                    let Some(spec) = imp.source.value.as_str() else {
                        continue;
                    };
                    if let Some(&dep_id) = self.graph.modules[mid].imports.get(spec) {
                        if let Some(specs) = &imp.specifiers {
                            for s in specs {
                                match s {
                                    ImportDeclarationSpecifier::ImportSpecifier(is) => {
                                        let local = is.local.name.to_string();
                                        let imported = is.imported.name().to_string();
                                        self.mod_tables[mid].imports.insert(
                                            local,
                                            ImportTarget::Named {
                                                module: dep_id,
                                                export_name: imported,
                                            },
                                        );
                                    }
                                    ImportDeclarationSpecifier::ImportDefaultSpecifier(id) => {
                                        let local = id.local.name.to_string();
                                        self.mod_tables[mid].imports.insert(
                                            local,
                                            ImportTarget::Named {
                                                module: dep_id,
                                                export_name: "default".to_string(),
                                            },
                                        );
                                    }
                                    ImportDeclarationSpecifier::ImportNamespaceSpecifier(ins) => {
                                        let local = ins.local.name.to_string();
                                        self.mod_tables[mid]
                                            .imports
                                            .insert(local, ImportTarget::Namespace(dep_id));
                                    }
                                }
                            }
                        }
                    }
                }
                Statement::ExportDeclaration(exp) => {
                    let names = self.register_declaration(mid, &exp.declaration)?;
                    for n in names {
                        self.mod_tables[mid]
                            .exports
                            .insert(n.clone(), ExportTarget::Local(n));
                    }
                }
                Statement::ExportNamedDeclaration(exp) => {
                    for sp in &exp.specifiers {
                        let exported = sp.exported.name().to_string();
                        let local = sp.local.name().to_string();
                        self.mod_tables[mid]
                            .exports
                            .insert(exported, ExportTarget::Local(local));
                    }
                }
                Statement::ExportFromDeclaration(exp) => {
                    if let Some(spec) = exp.source.value.as_str() {
                        if let Some(&dep_id) = self.graph.modules[mid].imports.get(spec) {
                            for sp in &exp.specifiers {
                                let exported = sp.exported.name().to_string();
                                let local = sp.local.name().to_string();
                                self.mod_tables[mid].exports.insert(
                                    exported,
                                    ExportTarget::ReExport {
                                        module: dep_id,
                                        export_name: local,
                                    },
                                );
                            }
                        }
                    }
                }
                Statement::ExportAllDeclaration(exp) => {
                    let Some(spec) = exp.source.value.as_str() else {
                        continue;
                    };
                    if let Some(&dep_id) = self.graph.modules[mid].imports.get(spec) {
                        if let Some(exported) = &exp.exported {
                            self.mod_tables[mid].exports.insert(
                                exported.name().to_string(),
                                ExportTarget::ReExportNamespace(dep_id),
                            );
                        } else {
                            self.mod_tables[mid].export_stars.push(dep_id);
                        }
                    }
                }
                Statement::ExportDefaultDeclaration(exp) => match &exp.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                        let fname = f
                            .id
                            .as_ref()
                            .map(|id| id.name.to_string())
                            .unwrap_or_else(|| "__default_fn".to_string());
                        self.mod_tables[mid].fn_asts.insert(fname.clone(), f);
                        self.mod_tables[mid]
                            .exports
                            .insert("default".to_string(), ExportTarget::Local(fname));
                    }
                    ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                        let cname = c
                            .id
                            .as_ref()
                            .map(|id| id.name.to_string())
                            .unwrap_or_else(|| "__default_class".to_string());
                        self.register_class_decl(mid, cname.clone(), c);
                        self.mod_tables[mid]
                            .exports
                            .insert("default".to_string(), ExportTarget::Local(cname));
                    }
                    ExportDefaultDeclarationKind::TSInterfaceDeclaration(i) => {
                        let iname = i.id.name.to_string();
                        self.register_interface_decl(mid, iname.clone(), i);
                        self.mod_tables[mid]
                            .exports
                            .insert("default".to_string(), ExportTarget::Local(iname));
                    }
                    other => {
                        if let Some(expr) = other.as_expression() {
                            self.mod_tables[mid].default_export_expr = Some(expr);
                            self.mod_tables[mid]
                                .exports
                                .insert("default".to_string(), ExportTarget::DefaultExpr);
                        }
                    }
                },
                Statement::FunctionDeclaration(f) => {
                    if let Some(id) = &f.id {
                        self.mod_tables[mid].fn_asts.insert(id.name.to_string(), f);
                    }
                }
                Statement::ClassDeclaration(c) => {
                    if let Some(id) = &c.id {
                        self.register_class_decl(mid, id.name.to_string(), c);
                    }
                }
                Statement::TSTypeAliasDeclaration(a) => {
                    self.mod_tables[mid]
                        .type_decls
                        .insert(a.id.name.to_string(), TypeDecl::Alias(a));
                }
                Statement::TSInterfaceDeclaration(i) => {
                    self.register_interface_decl(mid, i.id.name.to_string(), i);
                }
                Statement::TSEnumDeclaration(e) => {
                    self.register_enum_decl(mid, e)?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn register_declaration(
        &mut self,
        mid: ModuleId,
        decl: &'a Declaration<'a>,
    ) -> CompilerResult<Vec<String>> {
        let mut names = Vec::new();
        match decl {
            Declaration::FunctionDeclaration(f) => {
                if let Some(id) = &f.id {
                    let n = id.name.to_string();
                    self.mod_tables[mid].fn_asts.insert(n.clone(), f);
                    names.push(n);
                }
            }
            Declaration::ClassDeclaration(c) => {
                if let Some(id) = &c.id {
                    let n = id.name.to_string();
                    self.register_class_decl(mid, n.clone(), c);
                    names.push(n);
                }
            }
            Declaration::TSTypeAliasDeclaration(a) => {
                let n = a.id.name.to_string();
                self.mod_tables[mid]
                    .type_decls
                    .insert(n.clone(), TypeDecl::Alias(a));
                names.push(n);
            }
            Declaration::TSInterfaceDeclaration(i) => {
                let n = i.id.name.to_string();
                self.register_interface_decl(mid, n.clone(), i);
                names.push(n);
            }
            Declaration::TSEnumDeclaration(e) => {
                let n = e.id.name.to_string();
                self.register_enum_decl(mid, e)?;
                names.push(n);
            }
            Declaration::VariableDeclaration(v) => {
                for d in &v.declarations {
                    collect_binding_names(&d.id, &mut names);
                }
            }
            _ => {}
        }
        Ok(names)
    }

    fn register_interface_decl(
        &mut self,
        mid: ModuleId,
        name: String,
        iface: &'a TSInterfaceDeclaration<'a>,
    ) {
        match self.mod_tables[mid].type_decls.get_mut(&name) {
            Some(TypeDecl::Interfaces(list)) => list.push(iface),
            _ => {
                self.mod_tables[mid]
                    .type_decls
                    .insert(name, TypeDecl::Interfaces(vec![iface]));
            }
        }
    }

    fn register_class_decl(&mut self, mid: ModuleId, name: String, cls: &'a Class<'a>) {
        let id = self.classes.len();
        self.classes.push(ClassMeta {
            id,
            module: mid,
            name: name.clone(),
            ast: cls,
            parent: None,
            fields: Vec::new(),
            field_inits: Vec::new(),
            total_size: 8,
            constructor: None,
            ctor_params: Vec::new(),
            methods: HashMap::new(),
            static_fields: HashMap::new(),
            static_methods: HashMap::new(),
            getters: HashMap::new(),
        });
        self.mod_tables[mid].classes.insert(name.clone(), id);
        self.mod_tables[mid]
            .type_decls
            .insert(name, TypeDecl::Class(id));
    }

    fn register_enum_decl(
        &mut self,
        mid: ModuleId,
        en: &'a TSEnumDeclaration<'a>,
    ) -> CompilerResult<()> {
        let id = self.enums.len();
        let name = en.id.name.to_string();
        let mut num_members = HashMap::new();
        let mut str_members = HashMap::new();
        let mut next_num = 0.0f64;
        let mut is_string = false;

        for member in &en.body.members {
            let mname = match &member.id {
                TSEnumMemberName::Identifier(i) => i.name.to_string(),
                TSEnumMemberName::String(s) | TSEnumMemberName::ComputedString(s) => {
                    s.value.as_str().unwrap_or("").to_string()
                }
                TSEnumMemberName::ComputedTemplateString(_) => continue,
            };
            if let Some(init) = &member.initializer {
                if let Some(s) = eval_const_string(init) {
                    is_string = true;
                    str_members.insert(mname, s);
                } else if let Some(n) = eval_const_number(init, &num_members) {
                    num_members.insert(mname, n);
                    next_num = n + 1.0;
                } else {
                    return Err(self.err_type(
                        init.span().start,
                        format!("enum member '{name}.{mname}' initializer must be a constant"),
                    ));
                }
            } else {
                num_members.insert(mname, next_num);
                next_num += 1.0;
            }
        }

        let kind = if is_string {
            EnumKind::String
        } else {
            EnumKind::Numeric
        };
        self.enums.push(EnumInfo {
            id,
            name: name.clone(),
            kind,
            num_members,
            str_members,
        });
        self.mod_tables[mid].enums.insert(name.clone(), id);
        self.mod_tables[mid]
            .type_decls
            .insert(name, TypeDecl::Enum(id));
        Ok(())
    }

    fn resolve_export_origin(
        &self,
        mid: ModuleId,
        export_name: &str,
        visited: &mut HashSet<(ModuleId, String)>,
    ) -> Option<(ModuleId, String)> {
        if !visited.insert((mid, export_name.to_string())) {
            return None;
        }
        if let Some(target) = self.mod_tables[mid].exports.get(export_name) {
            return match target {
                ExportTarget::Local(local) => {
                    // If `local` was itself imported from another module, follow it!
                    if let Some(ImportTarget::Named {
                        module: src_m,
                        export_name: src_e,
                    }) = self.mod_tables[mid].imports.get(local)
                    {
                        self.resolve_export_origin(*src_m, src_e, visited)
                    } else {
                        Some((mid, local.clone()))
                    }
                }
                ExportTarget::DefaultExpr => Some((mid, "default".to_string())),
                ExportTarget::ReExport {
                    module: dep,
                    export_name: dep_exp,
                } => self.resolve_export_origin(*dep, dep_exp, visited),
                ExportTarget::ReExportNamespace(_) => None,
            };
        }
        // Check `export * from "..."`
        for &dep in &self.mod_tables[mid].export_stars {
            if let Some(found) = self.resolve_export_origin(dep, export_name, visited) {
                return Some(found);
            }
        }
        None
    }

    // ========================================================================
    // Deep Cross-Module Type Resolution (interfaces, aliases, generics, utility
    // types, keyof, typeof, indexed access, intersections, mapped/conditional)
    // ========================================================================

    fn resolve_type_in_module(
        &mut self,
        mid: ModuleId,
        ty: &'a TSType<'a>,
    ) -> CompilerResult<IrType> {
        let prev = self.cur_module;
        self.cur_module = mid;
        let res = self.resolve_ts_type(ty);
        self.cur_module = prev;
        res
    }

    fn resolve_ts_type(&mut self, ty: &'a TSType<'a>) -> CompilerResult<IrType> {
        match ty {
            TSType::TSAnyKeyword(kw) => Err(self.err_any(
                kw.span.start,
                "explicit 'any' type is not supported",
            )),
            TSType::TSUnknownKeyword(kw) => Err(self.err_type(
                kw.span.start,
                "unconstrained 'unknown' type is not supported; use a concrete type or union",
            )),
            TSType::TSNumberKeyword(_) => Ok(IrType::Number),
            TSType::TSBooleanKeyword(_) => Ok(IrType::Boolean),
            TSType::TSStringKeyword(_) => Ok(IrType::String),
            TSType::TSBigIntKeyword(_) => Ok(IrType::BigInt),
            TSType::TSVoidKeyword(_) => Ok(IrType::Void),
            TSType::TSUndefinedKeyword(_) => Ok(IrType::Undefined),
            TSType::TSNullKeyword(_) => Ok(IrType::Null),
            TSType::TSNeverKeyword(_) => Ok(IrType::Never),
            TSType::TSObjectKeyword(_) => Ok(IrType::Object(ObjectType::empty())),
            TSType::TSParenthesizedType(p) => self.resolve_ts_type(&p.type_annotation),
            TSType::TSLiteralType(lit) => match &lit.literal {
                TSLiteral::NumericLiteral(n) => Ok(IrType::Literal(LiteralType::Number(n.value))),
                TSLiteral::StringLiteral(s) => Ok(IrType::Literal(LiteralType::String(
                    s.value.as_str().unwrap_or("").to_string(),
                ))),
                TSLiteral::BooleanLiteral(b) => Ok(IrType::Literal(LiteralType::Boolean(b.value))),
                TSLiteral::BigIntLiteral(_) => Ok(IrType::BigInt),
                TSLiteral::TemplateLiteral(_) => Ok(IrType::String),
                TSLiteral::UnaryExpression(u) => {
                    if let Expression::NumericLiteral(n) = &u.argument {
                        let v = match u.operator {
                            UnaryOperator::UnaryNegation => -n.value,
                            _ => n.value,
                        };
                        Ok(IrType::Literal(LiteralType::Number(v)))
                    } else {
                        Ok(IrType::Number)
                    }
                }
            },
            TSType::TSTemplateLiteralType(_) => Ok(IrType::String),
            TSType::TSArrayType(arr) => {
                let elem = self.resolve_ts_type(&arr.element_type)?;
                Ok(IrType::Array(Box::new(elem)))
            }
            TSType::TSTupleType(tup) => {
                let mut elems = Vec::with_capacity(tup.element_types.len());
                for el in &tup.element_types {
                    match el {
                        TSTupleElement::TSOptionalType(opt) => {
                            let inner = self.resolve_ts_type(&opt.type_annotation)?;
                            elems.push(IrType::union(vec![inner, IrType::Undefined]));
                        }
                        TSTupleElement::TSNamedTupleMember(nm) => {
                            let inner = match &nm.element_type {
                                TSTupleElement::TSOptionalType(o) => {
                                    let t = self.resolve_ts_type(&o.type_annotation)?;
                                    IrType::union(vec![t, IrType::Undefined])
                                }
                                other => {
                                    if let Some(t) = other.as_ts_type() {
                                        self.resolve_ts_type(t)?
                                    } else {
                                        return Err(self.err_type(
                                            nm.span.start,
                                            "unsupported tuple member",
                                        ));
                                    }
                                }
                            };
                            if nm.optional {
                                elems.push(IrType::union(vec![inner, IrType::Undefined]));
                            } else {
                                elems.push(inner);
                            }
                        }
                        other => {
                            if let Some(t) = other.as_ts_type() {
                                elems.push(self.resolve_ts_type(t)?);
                            } else {
                                return Err(self.err_type(
                                    tup.span.start,
                                    "unsupported rest tuple element",
                                ));
                            }
                        }
                    }
                }
                Ok(IrType::Tuple(elems))
            }
            TSType::TSUnionType(u) => {
                let mut vs = Vec::with_capacity(u.types.len());
                for t in &u.types {
                    vs.push(self.resolve_ts_type(t)?);
                }
                Ok(IrType::union(vs))
            }
            TSType::TSIntersectionType(i) => {
                let mut merged = ObjectType::empty();
                let mut resolved_all = Vec::new();
                for t in &i.types {
                    let rt = self.resolve_ts_type(t)?;
                    resolved_all.push(rt);
                }
                for rt in &resolved_all {
                    if let IrType::Object(o) = rt {
                        for (k, f) in &o.fields {
                            merged.fields.insert(k.clone(), f.clone());
                        }
                    } else if let IrType::Class(cid) = rt {
                        for fl in &self.classes[*cid].fields {
                            merged.fields.insert(
                                fl.name.clone(),
                                ObjectField {
                                    name: fl.name.clone(),
                                    ty: fl.ty.clone(),
                                    optional: false,
                                    readonly: false,
                                },
                            );
                        }
                    }
                }
                if !merged.fields.is_empty() {
                    Ok(IrType::Object(merged))
                } else {
                    Ok(resolved_all.into_iter().next().unwrap_or(IrType::Never))
                }
            }
            TSType::TSTypeLiteral(lit) => {
                let mut obj = ObjectType::empty();
                self.collect_signatures_into_object(&lit.members, &mut obj)?;
                Ok(IrType::Object(obj))
            }
            TSType::TSFunctionType(ft) => {
                let mut params = Vec::new();
                for (idx, p) in ft.params.items.iter().enumerate() {
                    let pname = pattern_ident_name(&p.pattern).unwrap_or_else(|| format!("p{idx}"));
                    let Some(ta) = &p.type_annotation else {
                        return Err(self.err_any(
                            p.span.start,
                            format!("function type parameter '{pname}' has implicit 'any'"),
                        ));
                    };
                    let pty = self.resolve_ts_type(&ta.type_annotation)?;
                    params.push(FnParam {
                        name: pname,
                        ty: pty,
                        optional: p.optional,
                    });
                }
                let ret = self.resolve_ts_type(&ft.return_type.type_annotation)?;
                Ok(IrType::Function(FnSig {
                    params,
                    ret: Box::new(ret),
                }))
            }
            TSType::TSTypeOperatorType(op) => {
                let inner = self.resolve_ts_type(&op.type_annotation)?;
                match op.operator {
                    TSTypeOperatorOperator::Readonly => Ok(inner),
                    TSTypeOperatorOperator::Keyof => Ok(self.eval_keyof(&inner)),
                    TSTypeOperatorOperator::Unique => Ok(inner),
                }
            }
            TSType::TSIndexedAccessType(ia) => {
                let obj = self.resolve_ts_type(&ia.object_type)?;
                let idx = self.resolve_ts_type(&ia.index_type)?;
                self.eval_indexed_access(&obj, &idx, ia.span.start)
            }
            TSType::TSTypeQuery(q) => self.resolve_type_query(q),
            TSType::TSConditionalType(c) => {
                let check = self.resolve_ts_type(&c.check_type)?;
                let ext = self.resolve_ts_type(&c.extends_type)?;
                if check.is_assignable_to(&ext, &|a, b| self.is_subclass(a, b)) {
                    self.resolve_ts_type(&c.true_type)
                } else {
                    self.resolve_ts_type(&c.false_type)
                }
            }
            TSType::TSMappedType(m) => {
                let constraint = self.resolve_ts_type(&m.constraint)?;
                let keys = extract_string_literal_keys(&constraint);
                let key_param = m.key.name.to_string();
                let mut obj = ObjectType::empty();
                for k in keys {
                    let prev = self.type_params.insert(
                        key_param.clone(),
                        IrType::Literal(LiteralType::String(k.clone())),
                    );
                    let val_ty = match &m.type_annotation {
                        Some(ta) => self.resolve_ts_type(ta)?,
                        None => IrType::Undefined,
                    };
                    if let Some(p) = prev {
                        self.type_params.insert(key_param.clone(), p);
                    } else {
                        self.type_params.remove(&key_param);
                    }
                    let optional = matches!(
                        m.optional,
                        Some(TSMappedTypeModifierOperator::True)
                            | Some(TSMappedTypeModifierOperator::Plus)
                    );
                    let readonly = matches!(
                        m.readonly,
                        Some(TSMappedTypeModifierOperator::True)
                            | Some(TSMappedTypeModifierOperator::Plus)
                    );
                    obj.fields.insert(
                        k.clone(),
                        ObjectField {
                            name: k,
                            ty: val_ty,
                            optional,
                            readonly,
                        },
                    );
                }
                Ok(IrType::Object(obj))
            }
            TSType::TSTypeReference(tr) => self.resolve_type_reference(tr),
            TSType::TSThisType(_) => {
                if let Some(cid) = self.fn_stack.last().and_then(|s| s.this_class) {
                    Ok(IrType::Class(cid))
                } else {
                    Ok(IrType::Object(ObjectType::empty()))
                }
            }
            TSType::TSTypePredicate(_) => Ok(IrType::Boolean),
            TSType::JSDocNullableType(n) => {
                let inner = self.resolve_ts_type(&n.type_annotation)?;
                Ok(IrType::union(vec![inner, IrType::Null]))
            }
            TSType::JSDocNonNullableType(n) => {
                let inner = self.resolve_ts_type(&n.type_annotation)?;
                Ok(inner.non_nullable())
            }
            other => Err(self.err_type(
                other.span().start,
                "unsupported TypeScript type syntax",
            )),
        }
    }

    fn resolve_type_reference(&mut self, tr: &'a TSTypeReference<'a>) -> CompilerResult<IrType> {
        // Resolve type arguments first
        let mut type_args = Vec::new();
        if let Some(args) = &tr.type_arguments {
            for t in &args.params {
                type_args.push(self.resolve_ts_type(t)?);
            }
        }

        match &tr.type_name {
            TSTypeName::IdentifierReference(id) => {
                let name = id.name.as_str();
                // 1. Active generic type parameter
                if let Some(tp) = self.type_params.get(name) {
                    return Ok(tp.clone());
                }
                // 2. Built-in generic & utility types
                if let Some(builtin) = self.resolve_builtin_type(name, &type_args, tr.span.start)? {
                    return Ok(builtin);
                }
                // 3. Look up in current module or imported modules
                self.resolve_named_type(self.cur_module, name, &type_args, tr.span.start)
            }
            TSTypeName::QualifiedName(qn) => {
                // e.g. `ns.MyType` or `MyEnum.Member`
                if let TSTypeName::IdentifierReference(left) = &qn.left {
                    let lname = left.name.as_str();
                    let rname = qn.right.name.as_str();
                    if let Some(ImportTarget::Namespace(dep_id)) =
                        self.mod_tables[self.cur_module].imports.get(lname).cloned()
                    {
                        if let Some((orig_mod, orig_name)) =
                            self.resolve_export_origin(dep_id, rname, &mut HashSet::new())
                        {
                            return self.resolve_named_type(
                                orig_mod,
                                &orig_name,
                                &type_args,
                                tr.span.start,
                            );
                        }
                    }
                    // Enum member literal type: `Color.Red`
                    if let Some(&eid) = self.mod_tables[self.cur_module].enums.get(lname) {
                        let e = &self.enums[eid];
                        if let Some(&n) = e.num_members.get(rname) {
                            return Ok(IrType::Literal(LiteralType::Number(n)));
                        }
                        if let Some(s) = e.str_members.get(rname) {
                            return Ok(IrType::Literal(LiteralType::String(s.clone())));
                        }
                        return Ok(IrType::Enum(eid, e.kind));
                    }
                }
                Err(self.err_type(tr.span.start, "unresolved qualified type reference"))
            }
            TSTypeName::ThisExpression(_) => {
                if let Some(cid) = self.fn_stack.last().and_then(|s| s.this_class) {
                    Ok(IrType::Class(cid))
                } else {
                    Err(self.err_type(tr.span.start, "'this' type outside class"))
                }
            }
        }
    }

    fn resolve_builtin_type(
        &self,
        name: &str,
        args: &[IrType],
        offset: u32,
    ) -> CompilerResult<Option<IrType>> {
        match name {
            "Array" | "ReadonlyArray" => {
                let elem = args.first().cloned().ok_or_else(|| {
                    self.err_type(offset, "Array<T> requires a type argument")
                })?;
                Ok(Some(IrType::Array(Box::new(elem))))
            }
            "Partial" => {
                let inner = args
                    .first()
                    .ok_or_else(|| self.err_type(offset, "Partial<T> requires 1 type argument"))?;
                if let IrType::Object(o) = inner {
                    let mut out = ObjectType::empty();
                    for (k, f) in &o.fields {
                        let mut f2 = f.clone();
                        f2.optional = true;
                        out.fields.insert(k.clone(), f2);
                    }
                    Ok(Some(IrType::Object(out)))
                } else {
                    Ok(Some(inner.clone()))
                }
            }
            "Required" => {
                let inner = args
                    .first()
                    .ok_or_else(|| self.err_type(offset, "Required<T> requires 1 type argument"))?;
                if let IrType::Object(o) = inner {
                    let mut out = ObjectType::empty();
                    for (k, f) in &o.fields {
                        let mut f2 = f.clone();
                        f2.optional = false;
                        f2.ty = f2.ty.non_nullable();
                        out.fields.insert(k.clone(), f2);
                    }
                    Ok(Some(IrType::Object(out)))
                } else {
                    Ok(Some(inner.clone()))
                }
            }
            "Readonly" => {
                let inner = args
                    .first()
                    .ok_or_else(|| self.err_type(offset, "Readonly<T> requires 1 type argument"))?;
                if let IrType::Object(o) = inner {
                    let mut out = ObjectType::empty();
                    for (k, f) in &o.fields {
                        let mut f2 = f.clone();
                        f2.readonly = true;
                        out.fields.insert(k.clone(), f2);
                    }
                    Ok(Some(IrType::Object(out)))
                } else {
                    Ok(Some(inner.clone()))
                }
            }
            "Pick" => {
                if args.len() < 2 {
                    return Err(self.err_type(offset, "Pick<T, K> requires 2 type arguments"));
                }
                let keys: HashSet<String> = extract_string_literal_keys(&args[1]).into_iter().collect();
                if let IrType::Object(o) = &args[0] {
                    let mut out = ObjectType::empty();
                    for (k, f) in &o.fields {
                        if keys.contains(k) {
                            out.fields.insert(k.clone(), f.clone());
                        }
                    }
                    Ok(Some(IrType::Object(out)))
                } else {
                    Ok(Some(args[0].clone()))
                }
            }
            "Omit" => {
                if args.len() < 2 {
                    return Err(self.err_type(offset, "Omit<T, K> requires 2 type arguments"));
                }
                let keys: HashSet<String> = extract_string_literal_keys(&args[1]).into_iter().collect();
                if let IrType::Object(o) = &args[0] {
                    let mut out = ObjectType::empty();
                    for (k, f) in &o.fields {
                        if !keys.contains(k) {
                            out.fields.insert(k.clone(), f.clone());
                        }
                    }
                    Ok(Some(IrType::Object(out)))
                } else {
                    Ok(Some(args[0].clone()))
                }
            }
            "Record" => {
                if args.len() < 2 {
                    return Err(self.err_type(offset, "Record<K, V> requires 2 type arguments"));
                }
                let keys = extract_string_literal_keys(&args[0]);
                let mut out = ObjectType::empty();
                for k in keys {
                    out.fields.insert(
                        k.clone(),
                        ObjectField {
                            name: k,
                            ty: args[1].clone(),
                            optional: false,
                            readonly: false,
                        },
                    );
                }
                Ok(Some(IrType::Object(out)))
            }
            "NonNullable" => {
                let inner = args.first().ok_or_else(|| {
                    self.err_type(offset, "NonNullable<T> requires 1 type argument")
                })?;
                Ok(Some(inner.non_nullable()))
            }
            "ReturnType" => {
                let inner = args.first().ok_or_else(|| {
                    self.err_type(offset, "ReturnType<F> requires 1 type argument")
                })?;
                if let IrType::Function(sig) = inner {
                    Ok(Some((*sig.ret).clone()))
                } else {
                    Err(self.err_type(offset, "ReturnType<F> expects a function type"))
                }
            }
            "Parameters" => {
                let inner = args.first().ok_or_else(|| {
                    self.err_type(offset, "Parameters<F> requires 1 type argument")
                })?;
                if let IrType::Function(sig) = inner {
                    Ok(Some(IrType::Tuple(
                        sig.params.iter().map(|p| p.ty.clone()).collect(),
                    )))
                } else {
                    Err(self.err_type(offset, "Parameters<F> expects a function type"))
                }
            }
            "Extract" => {
                if args.len() < 2 {
                    return Err(self.err_type(offset, "Extract<T, U> requires 2 type arguments"));
                }
                let vs = match &args[0] {
                    IrType::Union(u) => u.clone(),
                    other => vec![other.clone()],
                };
                let kept: Vec<IrType> = vs
                    .into_iter()
                    .filter(|v| v.is_assignable_to(&args[1], &|a, b| self.is_subclass(a, b)))
                    .collect();
                Ok(Some(IrType::union(kept)))
            }
            "Exclude" => {
                if args.len() < 2 {
                    return Err(self.err_type(offset, "Exclude<T, U> requires 2 type arguments"));
                }
                let vs = match &args[0] {
                    IrType::Union(u) => u.clone(),
                    other => vec![other.clone()],
                };
                let kept: Vec<IrType> = vs
                    .into_iter()
                    .filter(|v| !v.is_assignable_to(&args[1], &|a, b| self.is_subclass(a, b)))
                    .collect();
                Ok(Some(IrType::union(kept)))
            }
            "Promise" => {
                // Synchronous AOT compilation unwraps Promise<T> -> T
                Ok(Some(args.first().cloned().unwrap_or(IrType::Void)))
            }
            "Number" => Ok(Some(IrType::Number)),
            "String" => Ok(Some(IrType::String)),
            "Boolean" => Ok(Some(IrType::Boolean)),
            other => Ok(net_builtins::resolve_builtin_net_type(other)),
        }
    }

    fn resolve_named_type(
        &mut self,
        mid: ModuleId,
        name: &str,
        type_args: &[IrType],
        offset: u32,
    ) -> CompilerResult<IrType> {
        if let Some(decl) = self.mod_tables[mid].type_decls.get(name).cloned() {
            let key = (mid, name.to_string());
            if !self.type_resolving.insert(key.clone()) {
                // Recursive type reference -> represent as heap object pointer
                return Ok(IrType::Object(ObjectType::empty()));
            }
            let res = match decl {
                TypeDecl::Alias(alias) => {
                    let prev_tp = self.bind_type_params(alias.type_parameters.as_deref(), type_args)?;
                    let r = self.resolve_type_in_module(mid, &alias.type_annotation);
                    self.type_params = prev_tp;
                    r
                }
                TypeDecl::Interfaces(ifaces) => {
                    let mut merged = ObjectType::empty();
                    for iface in ifaces {
                        let prev_tp =
                            self.bind_type_params(iface.type_parameters.as_deref(), type_args)?;
                        let prev_m = self.cur_module;
                        self.cur_module = mid;
                        // Traverse `extends` heritage clauses!
                        for ext in &iface.extends {
                            if let TSTypeName::IdentifierReference(id) = &ext.type_name {
                                let mut ext_args = Vec::new();
                                if let Some(ta) = &ext.type_arguments {
                                    for p in &ta.params {
                                        ext_args.push(self.resolve_ts_type(p)?);
                                    }
                                }
                                let base_ty = self.resolve_named_type(
                                    mid,
                                    id.name.as_str(),
                                    &ext_args,
                                    ext.span.start,
                                )?;
                                if let IrType::Object(bo) = base_ty {
                                    for (k, f) in bo.fields {
                                        merged.fields.insert(k, f);
                                    }
                                }
                            }
                        }
                        self.collect_signatures_into_object(&iface.body.body, &mut merged)?;
                        self.cur_module = prev_m;
                        self.type_params = prev_tp;
                    }
                    Ok(IrType::Object(merged))
                }
                TypeDecl::Class(cid) => Ok(IrType::Class(cid)),
                TypeDecl::Enum(eid) => Ok(IrType::Enum(eid, self.enums[eid].kind)),
            };
            self.type_resolving.remove(&key);
            return res;
        }

        // Check module imports!
        if let Some(ImportTarget::Named {
            module: dep_id,
            export_name,
        }) = self.mod_tables[mid].imports.get(name).cloned()
        {
            if let Some((orig_mod, orig_name)) =
                self.resolve_export_origin(dep_id, &export_name, &mut HashSet::new())
            {
                return self.resolve_named_type(orig_mod, &orig_name, type_args, offset);
            }
        }

        Err(self.err_type(offset, format!("unknown type '{name}'")))
    }

    fn bind_type_params(
        &mut self,
        decls: Option<&'a TSTypeParameterDeclaration<'a>>,
        args: &[IrType],
    ) -> CompilerResult<BTreeMap<String, IrType>> {
        let prev = self.type_params.clone();
        if let Some(decls) = decls {
            for (i, p) in decls.params.iter().enumerate() {
                let pname = p.name.name.to_string();
                let bound = if let Some(arg) = args.get(i) {
                    arg.clone()
                } else if let Some(def) = &p.default {
                    self.resolve_ts_type(def)?
                } else {
                    IrType::TypeParam(pname.clone())
                };
                self.type_params.insert(pname, bound);
            }
        }
        Ok(prev)
    }

    fn collect_signatures_into_object(
        &mut self,
        members: &'a [TSSignature<'a>],
        obj: &mut ObjectType,
    ) -> CompilerResult<()> {
        for sig in members {
            match sig {
                TSSignature::TSPropertySignature(prop) => {
                    let Some(k) = property_key_name(&prop.key) else {
                        continue;
                    };
                    let ty = match &prop.type_annotation {
                        Some(ta) => self.resolve_ts_type(&ta.type_annotation)?,
                        None => {
                            return Err(self.err_any(
                                prop.span.start,
                                format!("interface/type property '{k}' lacks a type annotation"),
                            ));
                        }
                    };
                    obj.fields.insert(
                        k.clone(),
                        ObjectField {
                            name: k,
                            ty,
                            optional: prop.optional,
                            readonly: prop.readonly,
                        },
                    );
                }
                TSSignature::TSMethodSignature(m) => {
                    let Some(k) = property_key_name(&m.key) else {
                        continue;
                    };
                    let mut params = Vec::new();
                    for (idx, p) in m.params.items.iter().enumerate() {
                        let pname =
                            pattern_ident_name(&p.pattern).unwrap_or_else(|| format!("p{idx}"));
                        let pty = match &p.type_annotation {
                            Some(ta) => self.resolve_ts_type(&ta.type_annotation)?,
                            None => {
                                return Err(self.err_any(
                                    p.span.start,
                                    format!("method signature '{k}' parameter '{pname}' has implicit 'any'"),
                                ));
                            }
                        };
                        params.push(FnParam {
                            name: pname,
                            ty: pty,
                            optional: p.optional,
                        });
                    }
                    let ret = match &m.return_type {
                        Some(rt) => self.resolve_ts_type(&rt.type_annotation)?,
                        None => IrType::Void,
                    };
                    obj.fields.insert(
                        k.clone(),
                        ObjectField {
                            name: k,
                            ty: IrType::Function(FnSig {
                                params,
                                ret: Box::new(ret),
                            }),
                            optional: m.optional,
                            readonly: false,
                        },
                    );
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn eval_keyof(&self, ty: &IrType) -> IrType {
        match ty {
            IrType::Object(o) => {
                let ks: Vec<IrType> = o
                    .fields
                    .keys()
                    .map(|k| IrType::Literal(LiteralType::String(k.clone())))
                    .collect();
                IrType::union(ks)
            }
            IrType::Class(cid) => {
                let ks: Vec<IrType> = self.classes[*cid]
                    .fields
                    .iter()
                    .map(|f| IrType::Literal(LiteralType::String(f.name.clone())))
                    .collect();
                IrType::union(ks)
            }
            _ => IrType::Never,
        }
    }

    fn eval_indexed_access(
        &self,
        obj: &IrType,
        idx: &IrType,
        offset: u32,
    ) -> CompilerResult<IrType> {
        match (obj, idx) {
            (IrType::Array(elem), IrType::Number) => Ok((**elem).clone()),
            (IrType::Tuple(elems), IrType::Literal(LiteralType::Number(n))) => {
                let i = *n as usize;
                elems.get(i).cloned().ok_or_else(|| {
                    self.err_type(offset, format!("tuple index {i} out of bounds"))
                })
            }
            (IrType::Tuple(elems), IrType::Number) => Ok(IrType::union(elems.clone())),
            (IrType::Object(o), IrType::Literal(LiteralType::String(k))) => {
                if let Some(f) = o.get(k) {
                    if f.optional {
                        Ok(IrType::union(vec![f.ty.clone(), IrType::Undefined]))
                    } else {
                        Ok(f.ty.clone())
                    }
                } else {
                    Err(self.err_type(offset, format!("property '{k}' does not exist on type")))
                }
            }
            (IrType::Object(o), IrType::Union(ks)) => {
                let mut vs = Vec::new();
                for k in ks {
                    if let IrType::Literal(LiteralType::String(name)) = k {
                        if let Some(f) = o.get(name) {
                            vs.push(f.ty.clone());
                        }
                    }
                }
                Ok(IrType::union(vs))
            }
            (IrType::Class(cid), IrType::Literal(LiteralType::String(k))) => {
                if let Some(f) = self.classes[*cid].fields.iter().find(|f| f.name == *k) {
                    Ok(f.ty.clone())
                } else {
                    Err(self.err_type(offset, format!("property '{k}' not found on class")))
                }
            }
            _ => Err(self.err_type(
                offset,
                format!(
                    "cannot index type '{}' with '{}'",
                    obj.display_name(),
                    idx.display_name()
                ),
            )),
        }
    }

    fn resolve_type_query(&self, q: &TSTypeQuery<'_>) -> CompilerResult<IrType> {
        if let TSTypeQueryExprName::IdentifierReference(id) = &q.expr_name {
            let name = id.name.as_str();
            if let Some(b) = self.lookup_value(name) {
                return Ok(match b {
                    ValueBinding::Local(_, t)
                    | ValueBinding::Global(_, t)
                    | ValueBinding::Capture { ty: t, .. } => t,
                    ValueBinding::Function(_, sig) => IrType::Function(sig),
                    ValueBinding::Class(cid) => IrType::Class(cid),
                    ValueBinding::Enum(eid) => IrType::Enum(eid, self.enums[eid].kind),
                    _ => IrType::Object(ObjectType::empty()),
                });
            }
            if let Some((_, sig)) = self.mod_tables[self.cur_module].fn_ids.get(name) {
                return Ok(IrType::Function(sig.clone()));
            }
            if let Some((_, ty, _)) = self.mod_tables[self.cur_module].globals.get(name) {
                return Ok(ty.clone());
            }
        }
        Err(self.err_type(q.span.start, "unresolved 'typeof' type query"))
    }

    // ========================================================================
    // Pass 2 & 3: Class Layout & Function Signature Resolution
    // ========================================================================

    fn resolve_all_classes(&mut self) -> CompilerResult<()> {
        let count = self.classes.len();
        // First link parent classes
        for cid in 0..count {
            let mid = self.classes[cid].module;
            let super_name = self.classes[cid]
                .ast
                .heritage
                .as_ref()
                .and_then(|h| match &h.expression {
                    Expression::Identifier(id) => Some(id.name.to_string()),
                    _ => None,
                });
            if let Some(sname) = super_name {
                if let Some(&pid) = self.mod_tables[mid].classes.get(&sname) {
                    self.classes[cid].parent = Some(pid);
                } else if let Some(ImportTarget::Named {
                    module: dep,
                    export_name,
                }) = self.mod_tables[mid].imports.get(&sname).cloned()
                {
                    if let Some((orig_m, orig_n)) =
                        self.resolve_export_origin(dep, &export_name, &mut HashSet::new())
                    {
                        if let Some(&pid) = self.mod_tables[orig_m].classes.get(&orig_n) {
                            self.classes[cid].parent = Some(pid);
                        }
                    }
                }
            }
        }

        // Compute fields & reserve constructor/method FuncIds
        for cid in 0..count {
            self.compute_class_layout(cid)?;
        }
        Ok(())
    }

    fn compute_class_layout(&mut self, cid: ClassId) -> CompilerResult<()> {
        if !self.classes[cid].fields.is_empty() || self.classes[cid].total_size > 8 {
            return Ok(());
        }
        if let Some(pid) = self.classes[cid].parent {
            self.compute_class_layout(pid)?;
        }

        let mid = self.classes[cid].module;
        let cls_ast = self.classes[cid].ast;
        let cls_name = self.classes[cid].name.clone();
        self.cur_module = mid;

        let mut fields: Vec<FieldLayout> = if let Some(pid) = self.classes[cid].parent {
            self.classes[pid].fields.clone()
        } else {
            Vec::new()
        };
        let mut field_inits: Vec<(String, u32, IrType, Option<&'a Expression<'a>>)> =
            if let Some(pid) = self.classes[cid].parent {
                self.classes[pid].field_inits.clone()
            } else {
                Vec::new()
            };
        let mut offset = fields
            .last()
            .map(|f| f.offset + f.size)
            .unwrap_or(4); // offset 0..4 is class_id header

        let mut methods: HashMap<String, (FuncId, FnSig)> =
            if let Some(pid) = self.classes[cid].parent {
                self.classes[pid].methods.clone()
            } else {
                HashMap::new()
            };
        let mut static_fields = HashMap::new();
        let mut static_methods = HashMap::new();
        let mut getters = HashMap::new();
        let mut ctor_params = Vec::new();
        let mut has_ctor = false;

        // Collect constructor parameter properties (`constructor(public x: number)`) first
        for el in &cls_ast.body.body {
            if let ClassElement::MethodDefinition(m) = el {
                if m.kind == MethodDefinitionKind::Constructor {
                    has_ctor = true;
                    for p in &m.value.params.items {
                        let pname = pattern_ident_name(&p.pattern).unwrap_or_else(|| "arg".into());
                        let pty = self.resolve_param_type(p, None)?;
                        ctor_params.push(FnParam {
                            name: pname.clone(),
                            ty: pty.clone(),
                            optional: p.optional || p.initializer.is_some(),
                        });
                        if p.accessibility.is_some() || p.readonly {
                            if !fields.iter().any(|f| f.name == pname) {
                                let (sz, al) = pty.mem_size_align();
                                offset = align_up(offset, al);
                                fields.push(FieldLayout {
                                    name: pname.clone(),
                                    ty: pty.clone(),
                                    offset,
                                    size: sz,
                                });
                                field_inits.push((pname, offset, pty, None));
                                offset += sz;
                            }
                        }
                    }
                }
            }
        }

        // Collect PropertyDefinitions and MethodDefinitions
        for el in &cls_ast.body.body {
            match el {
                ClassElement::PropertyDefinition(p) => {
                    let Some(pname) = property_key_name(&p.key) else {
                        continue;
                    };
                    let pty = if let Some(ta) = &p.type_annotation {
                        self.resolve_ts_type(&ta.type_annotation)?
                    } else if let Some(v) = &p.value {
                        self.quick_infer_const_type(v)?
                    } else {
                        return Err(self.err_any(
                            p.span.start,
                            format!("class field '{cls_name}.{pname}' requires a type annotation"),
                        ));
                    };
                    let eff_ty = if p.optional {
                        IrType::union(vec![pty, IrType::Undefined])
                    } else {
                        pty
                    };
                    if p.r#static {
                        let gid = self.globals.len();
                        self.globals.push(IrGlobal {
                            id: gid,
                            name: format!("{cls_name}::{pname}"),
                            ty: eff_ty.clone(),
                            mutable: !p.readonly,
                        });
                        static_fields.insert(pname, (gid, eff_ty));
                    } else if !fields.iter().any(|f| f.name == pname) {
                        let (sz, al) = eff_ty.mem_size_align();
                        offset = align_up(offset, al);
                        fields.push(FieldLayout {
                            name: pname.clone(),
                            ty: eff_ty.clone(),
                            offset,
                            size: sz,
                        });
                        field_inits.push((pname, offset, eff_ty, p.value.as_ref()));
                        offset += sz;
                    }
                }
                ClassElement::MethodDefinition(m) => {
                    if m.kind == MethodDefinitionKind::Constructor {
                        continue;
                    }
                    let Some(mname) = property_key_name(&m.key) else {
                        continue;
                    };
                    let sig = self.resolve_fn_signature(&m.value)?;
                    let fid = self.functions.len();
                    let mut params = Vec::new();
                    if !m.r#static {
                        params.push(("this".to_string(), IrType::Class(cid)));
                    }
                    for p in &sig.params {
                        params.push((p.name.clone(), p.ty.clone()));
                    }
                    self.functions.push(IrFunction {
                        id: fid,
                        name: format!("{cls_name}.{mname}"),
                        params,
                        ret: (*sig.ret).clone(),
                        locals: Vec::new(),
                        body: Vec::new(),
                        is_closure: false,
                        env_layout: None,
                    });
                    if m.kind == MethodDefinitionKind::Get {
                        getters.insert(mname, (fid, (*sig.ret).clone()));
                    } else if m.r#static {
                        static_methods.insert(mname, (fid, sig));
                    } else {
                        methods.insert(mname, (fid, sig));
                    }
                }
                _ => {}
            }
        }

        // Reserve constructor function (even if synthetic for field initializers)
        let ctor_id = if has_ctor || field_inits.iter().any(|(_, _, _, i)| i.is_some()) {
            let fid = self.functions.len();
            let mut params = vec![("this".to_string(), IrType::Class(cid))];
            for p in &ctor_params {
                params.push((p.name.clone(), p.ty.clone()));
            }
            self.functions.push(IrFunction {
                id: fid,
                name: format!("{cls_name}::constructor"),
                params,
                ret: IrType::Void,
                locals: Vec::new(),
                body: Vec::new(),
                is_closure: false,
                env_layout: None,
            });
            Some(fid)
        } else {
            None
        };

        let meta = &mut self.classes[cid];
        meta.fields = fields;
        meta.field_inits = field_inits;
        meta.total_size = align_up(offset.max(8), 8);
        meta.constructor = ctor_id;
        meta.ctor_params = ctor_params;
        meta.methods = methods;
        meta.static_fields = static_fields;
        meta.static_methods = static_methods;
        meta.getters = getters;
        Ok(())
    }

    fn resolve_module_fn_sigs(&mut self, mid: ModuleId) -> CompilerResult<()> {
        self.cur_module = mid;
        let fns: Vec<(String, &'a Function<'a>)> = self.mod_tables[mid]
            .fn_asts
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        for (name, f) in fns {
            // Skip generic functions — they are monomorphized on demand at call sites!
            if f.type_parameters
                .as_ref()
                .map(|tp| !tp.params.is_empty())
                .unwrap_or(false)
            {
                continue;
            }
            let sig = self.resolve_fn_signature(f)?;
            let fid = self.functions.len();
            self.functions.push(IrFunction {
                id: fid,
                name: name.clone(),
                params: sig
                    .params
                    .iter()
                    .map(|p| (p.name.clone(), p.ty.clone()))
                    .collect(),
                ret: (*sig.ret).clone(),
                locals: Vec::new(),
                body: Vec::new(),
                is_closure: false,
                env_layout: None,
            });
            self.mod_tables[mid].fn_ids.insert(name, (fid, sig));
        }
        Ok(())
    }

    fn resolve_fn_signature(&mut self, f: &'a Function<'a>) -> CompilerResult<FnSig> {
        let mut params = Vec::new();
        for p in &f.params.items {
            let pname = pattern_ident_name(&p.pattern).unwrap_or_else(|| "arg".to_string());
            let pty = self.resolve_param_type(p, None)?;
            params.push(FnParam {
                name: pname,
                ty: pty,
                optional: p.optional || p.initializer.is_some(),
            });
        }
        let ret = if let Some(rt) = &f.return_type {
            self.resolve_ts_type(&rt.type_annotation)?
        } else {
            // Will be refined during body lowering if omitted; default Void if no return values
            self.quick_infer_fn_return(f).unwrap_or(IrType::Void)
        };
        Ok(FnSig {
            params,
            ret: Box::new(ret),
        })
    }

    fn resolve_param_type(
        &mut self,
        p: &'a FormalParameter<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrType> {
        if let Some(ta) = &p.type_annotation {
            let t = self.resolve_ts_type(&ta.type_annotation)?;
            if p.optional && p.initializer.is_none() {
                Ok(IrType::union(vec![t, IrType::Undefined]))
            } else {
                Ok(t)
            }
        } else if let Some(ctx) = contextual {
            Ok(ctx.clone())
        } else if let Some(init) = &p.initializer {
            self.quick_infer_const_type(init)
        } else {
            let pname = pattern_ident_name(&p.pattern).unwrap_or_else(|| "<param>".to_string());
            Err(self.err_any(
                p.span.start,
                format!("parameter '{pname}' implicitly has type 'any'; add an explicit type annotation"),
            ))
        }
    }

    fn quick_infer_const_type(&self, expr: &Expression<'_>) -> CompilerResult<IrType> {
        match expr {
            Expression::NumericLiteral(_) => Ok(IrType::Number),
            Expression::StringLiteral(_) | Expression::TemplateLiteral(_) => Ok(IrType::String),
            Expression::BooleanLiteral(_) => Ok(IrType::Boolean),
            Expression::BigIntLiteral(_) => Ok(IrType::BigInt),
            Expression::NullLiteral(_) => Ok(IrType::Null),
            Expression::UnaryExpression(u) => match u.operator {
                UnaryOperator::LogicalNot => Ok(IrType::Boolean),
                UnaryOperator::Typeof => Ok(IrType::String),
                _ => Ok(IrType::Number),
            },
            Expression::ArrayExpression(arr) => {
                if let Some(first) = arr.elements.first().and_then(|e| e.as_expression()) {
                    let et = self.quick_infer_const_type(first)?;
                    Ok(IrType::Array(Box::new(et)))
                } else {
                    Err(self.err_any(
                        arr.span.start,
                        "empty array literal requires a type annotation (implicit 'any[]' forbidden)",
                    ))
                }
            }
            _ => Ok(IrType::Number),
        }
    }

    fn quick_infer_fn_return(&self, f: &Function<'_>) -> Option<IrType> {
        let body = f.body.as_ref()?;
        for stmt in &body.statements {
            if let Statement::ReturnStatement(r) = stmt {
                if let Some(arg) = &r.argument {
                    if let Ok(t) = self.quick_infer_const_type(arg) {
                        return Some(t);
                    }
                }
            }
        }
        None
    }

    // ========================================================================
    // Pass 4: Module Lowering (Top-level init, Functions, Classes)
    // ========================================================================

    fn lower_module(&mut self, mid: ModuleId) -> CompilerResult<()> {
        self.cur_module = mid;
        let prog = &self.programs[mid];

        // 1. Lower top-level variable declarations and statements into `init_stmts`
        // (using a temporary init FnScope so top-level `for` loops / destructuring can use locals)
        self.fn_stack.push(FnScope::new(0, Some(IrType::Void), None));
        for stmt in &prog.body {
            match stmt {
                Statement::VariableDeclaration(v) => {
                    self.lower_top_level_var_decl(mid, v)?;
                }
                Statement::ExportDeclaration(e) => {
                    if let Declaration::VariableDeclaration(v) = &e.declaration {
                        self.lower_top_level_var_decl(mid, v)?;
                    }
                }
                Statement::ExportNamedDeclaration(_)
                | Statement::ExportFromDeclaration(_) => {}
                Statement::ExportDefaultDeclaration(e) => {
                    if let Some(expr) = e.declaration.as_expression() {
                        let lowered = self.lower_expr(expr, None)?;
                        let gid = self.globals.len();
                        let ty = lowered.ty.widen();
                        self.globals.push(IrGlobal {
                            id: gid,
                            name: format!("mod{mid}::default"),
                            ty: ty.clone(),
                            mutable: false,
                        });
                        self.mod_tables[mid].default_export_global = Some((gid, ty.clone()));
                        self.init_stmts.push(IrStmt::SetGlobal {
                            global: gid,
                            ty,
                            value: lowered,
                        });
                    }
                }
                Statement::FunctionDeclaration(_)
                | Statement::ClassDeclaration(_)
                | Statement::TSTypeAliasDeclaration(_)
                | Statement::TSInterfaceDeclaration(_)
                | Statement::TSEnumDeclaration(_)
                | Statement::ImportDeclaration(_)
                | Statement::ExportAllDeclaration(_)
                | Statement::EmptyStatement(_) => {}
                other => {
                    let stmts = self.lower_stmt(other)?;
                    self.init_stmts.extend(stmts);
                }
            }
        }
        // Also initialize static class fields in this module
        let cls_ids: Vec<ClassId> = self.mod_tables[mid].classes.values().copied().collect();
        for cid in cls_ids {
            let ast = self.classes[cid].ast;
            let static_fields = self.classes[cid].static_fields.clone();
            for el in &ast.body.body {
                if let ClassElement::PropertyDefinition(p) = el {
                    if p.r#static {
                        if let (Some(pname), Some(val_expr)) = (property_key_name(&p.key), &p.value)
                        {
                            if let Some(&(gid, ref ty)) = static_fields.get(&pname) {
                                let lowered = self.lower_expr(val_expr, Some(ty))?;
                                let coerced = self.coerce_expr(lowered, ty, val_expr.span().start)?;
                                self.init_stmts.push(IrStmt::SetGlobal {
                                    global: gid,
                                    ty: ty.clone(),
                                    value: coerced,
                                });
                            }
                        }
                    }
                }
            }
        }
        self.fn_stack.pop();

        // 2. Lower all non-generic functions in this module
        let fn_list: Vec<(String, FuncId, FnSig, &'a Function<'a>)> = self.mod_tables[mid]
            .fn_ids
            .iter()
            .filter_map(|(name, (fid, sig))| {
                self.mod_tables[mid]
                    .fn_asts
                    .get(name)
                    .map(|ast| (name.clone(), *fid, sig.clone(), *ast))
            })
            .collect();
        for (_name, fid, sig, f_ast) in fn_list {
            self.lower_function_body(mid, fid, &sig, f_ast, None)?;
        }

        // 3. Lower all class constructors & methods in this module
        let cls_ids: Vec<ClassId> = self.mod_tables[mid].classes.values().copied().collect();
        for cid in cls_ids {
            self.lower_class_bodies(cid)?;
        }

        Ok(())
    }

    fn lower_top_level_var_decl(
        &mut self,
        mid: ModuleId,
        v: &'a VariableDeclaration<'a>,
    ) -> CompilerResult<()> {
        let mutable = v.kind != VariableDeclarationKind::Const;
        for d in &v.declarations {
            let annot = match &d.type_annotation {
                Some(ta) => Some(self.resolve_ts_type(&ta.type_annotation)?),
                None => None,
            };
            let init = match &d.init {
                Some(expr) => {
                    let e = self.lower_expr(expr, annot.as_ref())?;
                    if let Some(ref target) = annot {
                        self.coerce_expr(e, target, expr.span().start)?
                    } else {
                        e
                    }
                }
                None => {
                    let Some(ref t) = annot else {
                        return Err(self.err_any(
                            d.span.start,
                            "variable declaration requires either a type annotation or an initializer",
                        ));
                    };
                    self.default_expr_for_type(t)
                }
            };
            let var_ty = annot.unwrap_or_else(|| init.ty.widen());
            match &d.id {
                BindingPattern::BindingIdentifier(id) => {
                    let name = id.name.to_string();
                    let gid = self.globals.len();
                    self.globals.push(IrGlobal {
                        id: gid,
                        name: name.clone(),
                        ty: var_ty.clone(),
                        mutable,
                    });
                    self.mod_tables[mid]
                        .globals
                        .insert(name, (gid, var_ty.clone(), mutable));
                    self.init_stmts.push(IrStmt::SetGlobal {
                        global: gid,
                        ty: var_ty,
                        value: init,
                    });
                }
                pattern => {
                    // Destructuring at top level: store in temp global, extract fields into globals
                    let tmp_gid = self.globals.len();
                    self.globals.push(IrGlobal {
                        id: tmp_gid,
                        name: format!("__destr_{tmp_gid}"),
                        ty: var_ty.clone(),
                        mutable: false,
                    });
                    self.init_stmts.push(IrStmt::SetGlobal {
                        global: tmp_gid,
                        ty: var_ty.clone(),
                        value: init,
                    });
                    let base = IrExpr::new(var_ty.clone(), IrExprKind::GlobalGet(tmp_gid));
                    self.bind_destructure_top_level(mid, pattern, &base, mutable)?;
                }
            }
        }
        Ok(())
    }

    fn bind_destructure_top_level(
        &mut self,
        mid: ModuleId,
        pat: &'a BindingPattern<'a>,
        src: &IrExpr,
        mutable: bool,
    ) -> CompilerResult<()> {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.to_string();
                let ty = src.ty.widen();
                let gid = self.globals.len();
                self.globals.push(IrGlobal {
                    id: gid,
                    name: name.clone(),
                    ty: ty.clone(),
                    mutable,
                });
                self.mod_tables[mid]
                    .globals
                    .insert(name, (gid, ty.clone(), mutable));
                self.init_stmts.push(IrStmt::SetGlobal {
                    global: gid,
                    ty,
                    value: src.clone(),
                });
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                for prop in &obj_pat.properties {
                    let Some(fname) = property_key_name(&prop.key) else {
                        continue;
                    };
                    let field_expr = self.lower_field_access(src.clone(), &fname, prop.span.start)?;
                    self.bind_destructure_top_level(mid, &prop.value, &field_expr, mutable)?;
                }
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                for (i, el) in arr_pat.elements.iter().enumerate() {
                    let Some(sub_pat) = el.as_binding_pattern() else {
                        continue;
                    };
                    let elem_expr = self.lower_index_const(src.clone(), i, arr_pat.span.start)?;
                    self.bind_destructure_top_level(mid, sub_pat, &elem_expr, mutable)?;
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                self.bind_destructure_top_level(mid, &ap.left, src, mutable)?;
            }
        }
        Ok(())
    }

    fn lower_function_body(
        &mut self,
        mid: ModuleId,
        fid: FuncId,
        sig: &FnSig,
        f: &'a Function<'a>,
        this_class: Option<ClassId>,
    ) -> CompilerResult<()> {
        let prev_m = self.cur_module;
        self.cur_module = mid;
        let param_offset = if this_class.is_some() { 1u32 } else { 0u32 };
        let total_params = param_offset + sig.params.len() as u32;
        let explicit_ret = f.return_type.is_some();

        let mut scope = FnScope::new(
            total_params,
            if explicit_ret {
                Some((*sig.ret).clone())
            } else {
                None
            },
            this_class,
        );
        if let Some(cid) = this_class {
            scope.define("this".to_string(), ValueBinding::Local(0, IrType::Class(cid)));
        }
        for (i, p) in sig.params.iter().enumerate() {
            scope.define(
                p.name.clone(),
                ValueBinding::Local(param_offset + i as u32, p.ty.clone()),
            );
        }
        self.fn_stack.push(scope);

        let mut body_stmts = Vec::new();
        if let Some(body) = &f.body {
            for s in &body.statements {
                body_stmts.extend(self.lower_stmt(s)?);
            }
        }

        let finished = self.fn_stack.pop().unwrap();
        let final_ret = if explicit_ret {
            (*sig.ret).clone()
        } else if !finished.inferred_rets.is_empty() {
            IrType::union(finished.inferred_rets).widen()
        } else {
            (*sig.ret).clone()
        };

        self.functions[fid].locals = finished.locals;
        self.functions[fid].body = body_stmts;
        self.functions[fid].ret = final_ret.clone();
        // Update stored fn_ids return type if inferred
        if !explicit_ret && this_class.is_none() {
            if let Some(id) = &f.id {
                if let Some((_, stored_sig)) = self.mod_tables[mid].fn_ids.get_mut(id.name.as_str())
                {
                    stored_sig.ret = Box::new(final_ret);
                }
            }
        }
        self.cur_module = prev_m;
        Ok(())
    }

    fn lower_class_bodies(&mut self, cid: ClassId) -> CompilerResult<()> {
        let mid = self.classes[cid].module;
        let cls_ast = self.classes[cid].ast;
        let ctor_fid = self.classes[cid].constructor;
        let ctor_params = self.classes[cid].ctor_params.clone();
        let field_inits = self.classes[cid].field_inits.clone();
        let methods = self.classes[cid].methods.clone();
        let static_methods = self.classes[cid].static_methods.clone();
        let getters = self.classes[cid].getters.clone();

        // 1. Constructor
        if let Some(fid) = ctor_fid {
            self.cur_module = mid;
            let total_params = 1 + ctor_params.len() as u32;
            let mut scope = FnScope::new(total_params, Some(IrType::Void), Some(cid));
            scope.define("this".to_string(), ValueBinding::Local(0, IrType::Class(cid)));
            for (i, p) in ctor_params.iter().enumerate() {
                scope.define(p.name.clone(), ValueBinding::Local(1 + i as u32, p.ty.clone()));
            }
            self.fn_stack.push(scope);

            let mut body = Vec::new();
            // Emit field default initializers
            for (_fname, foff, fty, init_expr) in &field_inits {
                if let Some(expr) = init_expr {
                    let val = self.lower_expr(expr, Some(fty))?;
                    let coerced = self.coerce_expr(val, fty, expr.span().start)?;
                    body.push(IrStmt::Expr(IrExpr::new(
                        fty.clone(),
                        IrExprKind::FieldSet {
                            object: Box::new(IrExpr::new(IrType::Class(cid), IrExprKind::LocalGet(0))),
                            offset: *foff,
                            value: Box::new(coerced),
                        },
                    )));
                }
            }

            // Emit constructor parameter property assignments & explicit constructor body
            for el in &cls_ast.body.body {
                if let ClassElement::MethodDefinition(m) = el {
                    if m.kind == MethodDefinitionKind::Constructor {
                        for (i, p) in m.value.params.items.iter().enumerate() {
                            if p.accessibility.is_some() || p.readonly {
                                if let Some(pname) = pattern_ident_name(&p.pattern) {
                                    if let Some(fl) =
                                        self.classes[cid].fields.iter().find(|f| f.name == pname)
                                    {
                                        let foff = fl.offset;
                                        let fty = fl.ty.clone();
                                        body.push(IrStmt::Expr(IrExpr::new(
                                            fty.clone(),
                                            IrExprKind::FieldSet {
                                                object: Box::new(IrExpr::new(
                                                    IrType::Class(cid),
                                                    IrExprKind::LocalGet(0),
                                                )),
                                                offset: foff,
                                                value: Box::new(IrExpr::new(
                                                    fty,
                                                    IrExprKind::LocalGet(1 + i as u32),
                                                )),
                                            },
                                        )));
                                    }
                                }
                            }
                        }
                        if let Some(cb) = &m.value.body {
                            for s in &cb.statements {
                                body.extend(self.lower_stmt(s)?);
                            }
                        }
                    }
                }
            }

            let finished = self.fn_stack.pop().unwrap();
            self.functions[fid].locals = finished.locals;
            self.functions[fid].body = body;
        }

        // 2. Methods & getters
        for el in &cls_ast.body.body {
            if let ClassElement::MethodDefinition(m) = el {
                if m.kind == MethodDefinitionKind::Constructor {
                    continue;
                }
                let Some(mname) = property_key_name(&m.key) else {
                    continue;
                };
                if m.kind == MethodDefinitionKind::Get {
                    if let Some(&(fid, ref rty)) = getters.get(&mname) {
                        let sig = FnSig {
                            params: vec![],
                            ret: Box::new(rty.clone()),
                        };
                        self.lower_function_body(mid, fid, &sig, &m.value, Some(cid))?;
                    }
                } else if m.r#static {
                    if let Some((fid, sig)) = static_methods.get(&mname) {
                        self.lower_function_body(mid, *fid, sig, &m.value, None)?;
                    }
                } else if let Some((fid, sig)) = methods.get(&mname) {
                    self.lower_function_body(mid, *fid, sig, &m.value, Some(cid))?;
                }
            }
        }
        Ok(())
    }

    // ========================================================================
    // Statement Lowering
    // ========================================================================

    fn lower_stmt(&mut self, stmt: &'a Statement<'a>) -> CompilerResult<Vec<IrStmt>> {
        match stmt {
            Statement::EmptyStatement(_)
            | Statement::TSTypeAliasDeclaration(_)
            | Statement::TSInterfaceDeclaration(_)
            | Statement::TSEnumDeclaration(_) => Ok(vec![]),
            Statement::BlockStatement(b) => {
                self.fn_stack.last_mut().unwrap().push_scope();
                let mut out = Vec::new();
                for s in &b.body {
                    out.extend(self.lower_stmt(s)?);
                }
                self.fn_stack.last_mut().unwrap().pop_scope();
                Ok(vec![IrStmt::Block(out)])
            }
            Statement::VariableDeclaration(v) => self.lower_local_var_decl(v),
            Statement::ExpressionStatement(e) => {
                let lowered = self.lower_expr(&e.expression, None)?;
                Ok(vec![IrStmt::Expr(lowered)])
            }
            Statement::ReturnStatement(r) => {
                let expected_ret = self.fn_stack.last().and_then(|s| s.ret_ty.clone());
                if let Some(arg) = &r.argument {
                    let lowered = self.lower_expr(arg, expected_ret.as_ref())?;
                    let final_e = if let Some(ref exp) = expected_ret {
                        self.coerce_expr(lowered, exp, arg.span().start)?
                    } else {
                        self.fn_stack
                            .last_mut()
                            .unwrap()
                            .inferred_rets
                            .push(lowered.ty.clone());
                        lowered
                    };
                    Ok(vec![IrStmt::Return(Some(final_e))])
                } else {
                    Ok(vec![IrStmt::Return(None)])
                }
            }
            Statement::IfStatement(if_s) => {
                let cond = self.lower_expr(&if_s.test, None)?;
                let narrowing = self.detect_narrowing(&if_s.test);
                let complement = self.detect_complement_narrowing(&if_s.test);

                // Then branch (with narrowing if detected)
                self.fn_stack.last_mut().unwrap().push_scope();
                let mut then_body = Vec::new();
                if let Some((var_name, narrowed_ty, unbox_expr)) = &narrowing {
                    let loc_idx = self
                        .fn_stack
                        .last_mut()
                        .unwrap()
                        .alloc_local(var_name, narrowed_ty.clone());
                    self.fn_stack.last_mut().unwrap().define(
                        var_name.clone(),
                        ValueBinding::Local(loc_idx, narrowed_ty.clone()),
                    );
                    then_body.push(IrStmt::Let {
                        local: loc_idx,
                        ty: narrowed_ty.clone(),
                        init: unbox_expr.clone(),
                    });
                }
                then_body.extend(self.lower_stmt(&if_s.consequent)?);
                self.fn_stack.last_mut().unwrap().pop_scope();

                // Else branch (with complement narrowing if detected)
                let else_body = if let Some(alt) = &if_s.alternate {
                    self.fn_stack.last_mut().unwrap().push_scope();
                    let mut body = Vec::new();
                    if let Some((var_name, narrowed_ty, unbox_expr)) = &complement {
                        let loc_idx = self
                            .fn_stack
                            .last_mut()
                            .unwrap()
                            .alloc_local(var_name, narrowed_ty.clone());
                        self.fn_stack.last_mut().unwrap().define(
                            var_name.clone(),
                            ValueBinding::Local(loc_idx, narrowed_ty.clone()),
                        );
                        body.push(IrStmt::Let {
                            local: loc_idx,
                            ty: narrowed_ty.clone(),
                            init: unbox_expr.clone(),
                        });
                    }
                    body.extend(self.lower_stmt(alt)?);
                    self.fn_stack.last_mut().unwrap().pop_scope();
                    body
                } else {
                    vec![]
                };

                let mut out = vec![IrStmt::If {
                    cond,
                    then_body: then_body.clone(),
                    else_body,
                }];

                // Early-return narrowing: if `then` always exits and there is no `else`,
                // narrow the variable to the complement type for all following statements!
                if if_s.alternate.is_none() && stmts_always_exit(&then_body) {
                    if let Some((var_name, narrowed_ty, unbox_expr)) = complement {
                        let loc_idx = self
                            .fn_stack
                            .last_mut()
                            .unwrap()
                            .alloc_local(&var_name, narrowed_ty.clone());
                        self.fn_stack.last_mut().unwrap().define(
                            var_name,
                            ValueBinding::Local(loc_idx, narrowed_ty.clone()),
                        );
                        out.push(IrStmt::Let {
                            local: loc_idx,
                            ty: narrowed_ty,
                            init: unbox_expr,
                        });
                    }
                }

                Ok(out)
            }
            Statement::WhileStatement(w) => {
                let cond = self.lower_expr(&w.test, None)?;
                let body = self.lower_stmt(&w.body)?;
                Ok(vec![IrStmt::While {
                    label: None,
                    cond,
                    body,
                }])
            }
            Statement::DoWhileStatement(w) => {
                let body = self.lower_stmt(&w.body)?;
                let cond = self.lower_expr(&w.test, None)?;
                Ok(vec![IrStmt::DoWhile {
                    label: None,
                    body,
                    cond,
                }])
            }
            Statement::ForStatement(f) => {
                self.fn_stack.last_mut().unwrap().push_scope();
                let init = match &f.init {
                    Some(ForStatementInit::VariableDeclaration(v)) => {
                        let stmts = self.lower_local_var_decl(v)?;
                        Some(Box::new(IrStmt::Block(stmts)))
                    }
                    Some(other) => {
                        if let Some(e) = other.as_expression() {
                            Some(Box::new(IrStmt::Expr(self.lower_expr(e, None)?)))
                        } else {
                            None
                        }
                    }
                    None => None,
                };
                let cond = match &f.test {
                    Some(t) => Some(self.lower_expr(t, None)?),
                    None => None,
                };
                let update = match &f.update {
                    Some(u) => Some(self.lower_expr(u, None)?),
                    None => None,
                };
                let body = self.lower_stmt(&f.body)?;
                self.fn_stack.last_mut().unwrap().pop_scope();
                Ok(vec![IrStmt::For {
                    label: None,
                    init,
                    cond,
                    update,
                    body,
                }])
            }
            Statement::ForOfStatement(f) => self.lower_for_of(f),
            Statement::SwitchStatement(sw) => self.lower_switch(sw),
            Statement::LabeledStatement(l) => {
                let label = l.label.name.to_string();
                let mut inner = self.lower_stmt(&l.body)?;
                if let Some(first) = inner.first_mut() {
                    match first {
                        IrStmt::While { label: lb, .. }
                        | IrStmt::DoWhile { label: lb, .. }
                        | IrStmt::For { label: lb, .. } => *lb = Some(label),
                        _ => {}
                    }
                }
                Ok(inner)
            }
            Statement::BreakStatement(b) => {
                Ok(vec![IrStmt::Break(b.label.as_ref().map(|l| l.name.to_string()))])
            }
            Statement::ContinueStatement(c) => {
                Ok(vec![IrStmt::Continue(c.label.as_ref().map(|l| l.name.to_string()))])
            }
            Statement::ThrowStatement(t) => {
                let msg = self.lower_expr(&t.argument, None)?;
                self.wasi_usage.stderr = true;
                Ok(vec![IrStmt::Expr(IrExpr::new(
                    IrType::Never,
                    IrExprKind::Trap(Some(Box::new(msg))),
                ))])
            }
            Statement::FunctionDeclaration(f) => {
                // Local nested function -> lower as closure variable in current scope!
                if let Some(id) = &f.id {
                    let name = id.name.to_string();
                    let sig = self.resolve_fn_signature(f)?;
                    let clos = self.lower_nested_closure(
                        &f.params,
                        f.return_type.as_deref(),
                        f.body.as_deref(),
                        None,
                        Some(&IrType::Function(sig.clone())),
                        f.span.start,
                    )?;
                    let loc_idx = self
                        .fn_stack
                        .last_mut()
                        .unwrap()
                        .alloc_local(&name, clos.ty.clone());
                    self.fn_stack
                        .last_mut()
                        .unwrap()
                        .define(name, ValueBinding::Local(loc_idx, clos.ty.clone()));
                    return Ok(vec![IrStmt::Let {
                        local: loc_idx,
                        ty: clos.ty.clone(),
                        init: clos,
                    }]);
                }
                Ok(vec![])
            }
            other => Err(CompilerError::Unsupported {
                loc: self.loc(self.cur_module, other.span().start),
                message: "unsupported statement kind".to_string(),
            }),
        }
    }

    fn lower_local_var_decl(
        &mut self,
        v: &'a VariableDeclaration<'a>,
    ) -> CompilerResult<Vec<IrStmt>> {
        let mut stmts = Vec::new();
        for d in &v.declarations {
            let annot = match &d.type_annotation {
                Some(ta) => Some(self.resolve_ts_type(&ta.type_annotation)?),
                None => None,
            };
            let init = match &d.init {
                Some(expr) => {
                    let e = self.lower_expr(expr, annot.as_ref())?;
                    if let Some(ref target) = annot {
                        self.coerce_expr(e, target, expr.span().start)?
                    } else {
                        e
                    }
                }
                None => {
                    let Some(ref t) = annot else {
                        return Err(self.err_any(
                            d.span.start,
                            "variable declaration without initializer or type annotation implicitly has type 'any'",
                        ));
                    };
                    self.default_expr_for_type(t)
                }
            };
            let var_ty = annot.unwrap_or_else(|| init.ty.widen());
            self.bind_destructure_local(&d.id, init, var_ty, &mut stmts)?;
        }
        Ok(stmts)
    }

    fn bind_destructure_local(
        &mut self,
        pat: &'a BindingPattern<'a>,
        val: IrExpr,
        ty: IrType,
        stmts: &mut Vec<IrStmt>,
    ) -> CompilerResult<()> {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.to_string();
                let loc_idx = self.fn_stack.last_mut().unwrap().alloc_local(&name, ty.clone());
                self.fn_stack
                    .last_mut()
                    .unwrap()
                    .define(name, ValueBinding::Local(loc_idx, ty.clone()));
                stmts.push(IrStmt::Let {
                    local: loc_idx,
                    ty,
                    init: val,
                });
            }
            BindingPattern::ObjectPattern(obj_pat) => {
                let tmp = self.fn_stack.last_mut().unwrap().alloc_local("__destr", ty.clone());
                stmts.push(IrStmt::Let {
                    local: tmp,
                    ty: ty.clone(),
                    init: val,
                });
                let base = IrExpr::new(ty, IrExprKind::LocalGet(tmp));
                for prop in &obj_pat.properties {
                    let Some(fname) = property_key_name(&prop.key) else {
                        continue;
                    };
                    let fexpr = self.lower_field_access(base.clone(), &fname, prop.span.start)?;
                    let fty = fexpr.ty.clone();
                    self.bind_destructure_local(&prop.value, fexpr, fty, stmts)?;
                }
            }
            BindingPattern::ArrayPattern(arr_pat) => {
                let tmp = self.fn_stack.last_mut().unwrap().alloc_local("__destr", ty.clone());
                stmts.push(IrStmt::Let {
                    local: tmp,
                    ty: ty.clone(),
                    init: val,
                });
                let base = IrExpr::new(ty, IrExprKind::LocalGet(tmp));
                for (i, el) in arr_pat.elements.iter().enumerate() {
                    let Some(sub_pat) = el.as_binding_pattern() else {
                        continue;
                    };
                    let elem = self.lower_index_const(base.clone(), i, arr_pat.span.start)?;
                    let ety = elem.ty.clone();
                    self.bind_destructure_local(sub_pat, elem, ety, stmts)?;
                }
            }
            BindingPattern::AssignmentPattern(ap) => {
                self.bind_destructure_local(&ap.left, val, ty, stmts)?;
            }
        }
        Ok(())
    }

    fn lower_for_of(&mut self, f: &'a ForOfStatement<'a>) -> CompilerResult<Vec<IrStmt>> {
        let iter_expr = self.lower_expr(&f.right, None)?;
        let (elem_ty, is_str) = match &iter_expr.ty {
            IrType::Array(el) => ((**el).clone(), false),
            IrType::String => (IrType::String, true),
            other => {
                return Err(self.err_type(
                    f.right.span().start,
                    format!("for..of expects an array or string, got '{}'", other.display_name()),
                ));
            }
        };

        self.fn_stack.last_mut().unwrap().push_scope();
        let arr_loc = self
            .fn_stack
            .last_mut()
            .unwrap()
            .alloc_local("__iter", iter_expr.ty.clone());
        let idx_loc = self
            .fn_stack
            .last_mut()
            .unwrap()
            .alloc_local("__idx", IrType::Number);
        let len_loc = self
            .fn_stack
            .last_mut()
            .unwrap()
            .alloc_local("__len", IrType::Number);

        let len_expr = if is_str {
            IrExpr::new(
                IrType::Number,
                IrExprKind::StringLen(Box::new(IrExpr::new(
                    iter_expr.ty.clone(),
                    IrExprKind::LocalGet(arr_loc),
                ))),
            )
        } else {
            IrExpr::new(
                IrType::Number,
                IrExprKind::ArrayLen(Box::new(IrExpr::new(
                    iter_expr.ty.clone(),
                    IrExprKind::LocalGet(arr_loc),
                ))),
            )
        };

        let elem_access = if is_str {
            IrExpr::new(
                IrType::String,
                IrExprKind::StringCharAt {
                    s: Box::new(IrExpr::new(IrType::String, IrExprKind::LocalGet(arr_loc))),
                    index: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                },
            )
        } else {
            IrExpr::new(
                elem_ty.clone(),
                IrExprKind::ArrayGet {
                    array: Box::new(IrExpr::new(
                        iter_expr.ty.clone(),
                        IrExprKind::LocalGet(arr_loc),
                    )),
                    index: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                    elem_ty: elem_ty.clone(),
                },
            )
        };

        let mut loop_body = Vec::new();
        if let ForStatementLeft::VariableDeclaration(vd) = &f.left {
            if let Some(d) = vd.declarations.first() {
                self.bind_destructure_local(&d.id, elem_access, elem_ty, &mut loop_body)?;
            }
        }
        loop_body.extend(self.lower_stmt(&f.body)?);
        self.fn_stack.last_mut().unwrap().pop_scope();

        let init = IrStmt::Block(vec![
            IrStmt::Let {
                local: arr_loc,
                ty: iter_expr.ty.clone(),
                init: iter_expr,
            },
            IrStmt::Let {
                local: len_loc,
                ty: IrType::Number,
                init: len_expr,
            },
            IrStmt::Let {
                local: idx_loc,
                ty: IrType::Number,
                init: IrExpr::new(IrType::Number, IrExprKind::Number(0.0)),
            },
        ]);
        let cond = IrExpr::new(
            IrType::Boolean,
            IrExprKind::Binary {
                op: BinaryOp::Lt,
                left: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                right: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(len_loc))),
            },
        );
        let update = IrExpr::new(
            IrType::Number,
            IrExprKind::LocalSet(
                idx_loc,
                Box::new(IrExpr::new(
                    IrType::Number,
                    IrExprKind::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(IrExpr::new(IrType::Number, IrExprKind::LocalGet(idx_loc))),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(1.0))),
                    },
                )),
            ),
        );

        Ok(vec![IrStmt::For {
            label: None,
            init: Some(Box::new(init)),
            cond: Some(cond),
            update: Some(update),
            body: loop_body,
        }])
    }

    fn lower_switch(&mut self, sw: &'a SwitchStatement<'a>) -> CompilerResult<Vec<IrStmt>> {
        let disc = self.lower_expr(&sw.discriminant, None)?;
        let disc_ty = disc.ty.clone();
        let disc_loc = self
            .fn_stack
            .last_mut()
            .unwrap()
            .alloc_local("__switch", disc_ty.clone());

        // Detect discriminated union switch: `switch (shape.kind) { case "circle": ... }`
        let disc_union_var: Option<(String, String, Vec<IrType>, IrExpr)> =
            if let Expression::StaticMemberExpression(mem) = &sw.discriminant {
                if let Expression::Identifier(id) = &mem.object {
                    let vname = id.name.to_string();
                    let fname = mem.property.name.to_string();
                    if let Some(binding) = self.lookup_value(&vname) {
                        let bty = binding_type(&binding);
                        if let IrType::Union(vs) = bty {
                            if let UnionRepr::TaggedBox(variants) = IrType::union_repr(&vs) {
                                let base_e = self.binding_to_expr(&binding, id.span.start)?;
                                Some((vname, fname, variants, base_e))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

        let mut stmts = vec![IrStmt::Let {
            local: disc_loc,
            ty: disc_ty.clone(),
            init: disc,
        }];

        // Build nested if/else-if chain for switch cases
        let mut default_body: Vec<IrStmt> = Vec::new();
        let mut cases: Vec<(IrExpr, Vec<IrStmt>)> = Vec::new();

        for case in &sw.cases {
            if let Some(test_expr) = &case.test {
                let t = self.lower_expr(test_expr, Some(&disc_ty))?;
                let cond = IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Binary {
                        op: BinaryOp::Eq,
                        left: Box::new(IrExpr::new(disc_ty.clone(), IrExprKind::LocalGet(disc_loc))),
                        right: Box::new(t),
                    },
                );
                self.fn_stack.last_mut().unwrap().push_scope();
                let mut body = Vec::new();

                // Apply discriminated union narrowing for this case!
                if let Some((ref vname, ref fname, ref variants, ref base_e)) = disc_union_var {
                    if let Some(lit_s) = eval_const_string(test_expr) {
                        if let Some(matched) = find_discriminated_variant(variants, fname, &lit_s) {
                            let nloc = self
                                .fn_stack
                                .last_mut()
                                .unwrap()
                                .alloc_local(vname, matched.clone());
                            self.fn_stack.last_mut().unwrap().define(
                                vname.clone(),
                                ValueBinding::Local(nloc, matched.clone()),
                            );
                            body.push(IrStmt::Let {
                                local: nloc,
                                ty: matched.clone(),
                                init: IrExpr::new(
                                    matched.clone(),
                                    IrExprKind::UnionUnbox {
                                        expr: Box::new(base_e.clone()),
                                        target_ty: matched,
                                    },
                                ),
                            });
                        }
                    }
                }

                for s in &case.consequent {
                    if matches!(s, Statement::BreakStatement(_)) {
                        break;
                    }
                    body.extend(self.lower_stmt(s)?);
                }
                self.fn_stack.last_mut().unwrap().pop_scope();
                cases.push((cond, body));
            } else {
                self.fn_stack.last_mut().unwrap().push_scope();
                for s in &case.consequent {
                    if matches!(s, Statement::BreakStatement(_)) {
                        break;
                    }
                    default_body.extend(self.lower_stmt(s)?);
                }
                self.fn_stack.last_mut().unwrap().pop_scope();
            }
        }

        let mut cur_else = default_body;
        for (cond, then_body) in cases.into_iter().rev() {
            cur_else = vec![IrStmt::If {
                cond,
                then_body,
                else_body: cur_else,
            }];
        }
        stmts.extend(cur_else);
        Ok(stmts)
    }

    /// Detects simple type narrowing guards inside `if (...)`:
    /// - `typeof x === "number"` / `"string"` / `"boolean"`
    /// - `x !== null` / `x !== undefined`
    /// - `x.kind === "circle"` (discriminated union)
    fn detect_complement_narrowing(
        &mut self,
        test: &'a Expression<'a>,
    ) -> Option<(String, IrType, IrExpr)> {
        let Expression::BinaryExpression(b) = test else {
            return None;
        };
        if matches!(
            b.operator,
            BinaryOperator::StrictEquality | BinaryOperator::Equality
        ) {
            // 1. Discriminated union complement: `d.kind === "percent"` -> remaining variant
            if let (Expression::StaticMemberExpression(mem), Expression::StringLiteral(s)) =
                (&b.left, &b.right)
            {
                if let Expression::Identifier(id) = &mem.object {
                    let vname = id.name.to_string();
                    let fname = mem.property.name.to_string();
                    if let Some(binding) = self.lookup_value(&vname) {
                        let bty = binding_type(&binding);
                        if let IrType::Union(vs) = bty {
                            if let UnionRepr::TaggedBox(variants) = IrType::union_repr(&vs) {
                                let matched = find_discriminated_variant(
                                    &variants,
                                    &fname,
                                    s.value.as_str().unwrap_or(""),
                                )?;
                                let remaining: Vec<IrType> = variants
                                    .into_iter()
                                    .filter(|v| v != &matched)
                                    .collect();
                                if remaining.len() == 1 {
                                    let target = remaining.into_iter().next().unwrap();
                                    let base = self.binding_to_expr(&binding, id.span.start).ok()?;
                                    let unbox = IrExpr::new(
                                        target.clone(),
                                        IrExprKind::UnionUnbox {
                                            expr: Box::new(base),
                                            target_ty: target.clone(),
                                        },
                                    );
                                    return Some((vname, target, unbox));
                                }
                            }
                        }
                    }
                }
            }
            // 2. `typeof x === "number"` complement when 2-variant union
            if let (Expression::UnaryExpression(u), Expression::StringLiteral(s)) =
                (&b.left, &b.right)
            {
                if u.operator == UnaryOperator::Typeof {
                    if let Expression::Identifier(id) = &u.argument {
                        let vname = id.name.to_string();
                        if let Some(binding) = self.lookup_value(&vname) {
                            let bty = binding_type(&binding);
                            if let IrType::Union(vs) = bty {
                                if let UnionRepr::TaggedBox(variants) = IrType::union_repr(&vs) {
                                    let remaining: Vec<IrType> = variants
                                        .into_iter()
                                        .filter(|v| match s.value.as_str() {
                                            Some("number") => !v.is_number_like(),
                                            Some("string") => !v.is_string_like(),
                                            Some("boolean") => !v.is_boolean_like(),
                                            _ => true,
                                        })
                                        .collect();
                                    if remaining.len() == 1 {
                                        let target = remaining.into_iter().next().unwrap();
                                        let base =
                                            self.binding_to_expr(&binding, id.span.start).ok()?;
                                        let unbox = IrExpr::new(
                                            target.clone(),
                                            IrExprKind::UnionUnbox {
                                                expr: Box::new(base),
                                                target_ty: target.clone(),
                                            },
                                        );
                                        return Some((vname, target, unbox));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // 3. `x === null` / `x === undefined` -> complement is non-nullish!
            if let Expression::Identifier(id) = &b.left {
                let is_nullish_rhs = matches!(b.right, Expression::NullLiteral(_))
                    || matches!(&b.right, Expression::Identifier(r) if r.name == "undefined");
                if is_nullish_rhs {
                    let vname = id.name.to_string();
                    if let Some(binding) = self.lookup_value(&vname) {
                        let bty = binding_type(&binding);
                        if let IrType::Union(vs) = bty {
                            let non_null: Vec<IrType> = vs
                                .into_iter()
                                .filter(|v| !matches!(v, IrType::Null | IrType::Undefined))
                                .collect();
                            if non_null.len() == 1 {
                                let target = non_null.into_iter().next().unwrap();
                                let base = self.binding_to_expr(&binding, id.span.start).ok()?;
                                let unbox = if matches!(
                                    IrType::union_repr(&[target.clone(), IrType::Null]),
                                    UnionRepr::NullablePtr(_)
                                ) {
                                    IrExpr::new(target.clone(), base.kind)
                                } else {
                                    IrExpr::new(
                                        target.clone(),
                                        IrExprKind::UnionUnbox {
                                            expr: Box::new(base),
                                            target_ty: target.clone(),
                                        },
                                    )
                                };
                                return Some((vname, target, unbox));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn detect_narrowing(&mut self, test: &'a Expression<'a>) -> Option<(String, IrType, IrExpr)> {
        let Expression::BinaryExpression(b) = test else {
            return None;
        };
        // 1. `typeof x === "number"`
        if matches!(b.operator, BinaryOperator::StrictEquality | BinaryOperator::Equality) {
            if let (Expression::UnaryExpression(u), Expression::StringLiteral(s)) =
                (&b.left, &b.right)
            {
                if u.operator == UnaryOperator::Typeof {
                    if let Expression::Identifier(id) = &u.argument {
                        let vname = id.name.to_string();
                        if let Some(binding) = self.lookup_value(&vname) {
                            let bty = binding_type(&binding);
                            if let IrType::Union(vs) = bty {
                                if let UnionRepr::TaggedBox(variants) = IrType::union_repr(&vs) {
                                    let target = match s.value.as_str() {
                                        Some("number") => {
                                            variants.into_iter().find(|v| v.is_number_like())
                                        }
                                        Some("string") => {
                                            variants.into_iter().find(|v| v.is_string_like())
                                        }
                                        Some("boolean") => {
                                            variants.into_iter().find(|v| v.is_boolean_like())
                                        }
                                        _ => None,
                                    }?;
                                    let base = self.binding_to_expr(&binding, id.span.start).ok()?;
                                    let unbox = IrExpr::new(
                                        target.clone(),
                                        IrExprKind::UnionUnbox {
                                            expr: Box::new(base),
                                            target_ty: target.clone(),
                                        },
                                    );
                                    return Some((vname, target, unbox));
                                }
                            }
                        }
                    }
                }
            }
            // 2. Discriminated union: `shape.kind === "circle"`
            if let (Expression::StaticMemberExpression(mem), Expression::StringLiteral(s)) =
                (&b.left, &b.right)
            {
                if let Expression::Identifier(id) = &mem.object {
                    let vname = id.name.to_string();
                    let fname = mem.property.name.to_string();
                    if let Some(binding) = self.lookup_value(&vname) {
                        let bty = binding_type(&binding);
                        if let IrType::Union(vs) = bty {
                            if let UnionRepr::TaggedBox(variants) = IrType::union_repr(&vs) {
                                if let Some(matched) = find_discriminated_variant(
                                    &variants,
                                    &fname,
                                    s.value.as_str().unwrap_or(""),
                                ) {
                                    let base = self.binding_to_expr(&binding, id.span.start).ok()?;
                                    let unbox = IrExpr::new(
                                        matched.clone(),
                                        IrExprKind::UnionUnbox {
                                            expr: Box::new(base),
                                            target_ty: matched.clone(),
                                        },
                                    );
                                    return Some((vname, matched, unbox));
                                }
                            }
                        }
                    }
                }
            }
        }
        // 3. `x !== null` / `x !== undefined`
        if matches!(
            b.operator,
            BinaryOperator::StrictInequality | BinaryOperator::Inequality
        ) {
            if let Expression::Identifier(id) = &b.left {
                let is_nullish_rhs = matches!(b.right, Expression::NullLiteral(_))
                    || matches!(&b.right, Expression::Identifier(r) if r.name == "undefined");
                if is_nullish_rhs {
                    let vname = id.name.to_string();
                    if let Some(binding) = self.lookup_value(&vname) {
                        let bty = binding_type(&binding);
                        if let IrType::Union(vs) = &bty {
                            let narrowed = bty.non_nullable();
                            if narrowed != bty && narrowed != IrType::Never {
                                let base = self.binding_to_expr(&binding, id.span.start).ok()?;
                                let expr = match IrType::union_repr(vs) {
                                    UnionRepr::NullablePtr(_) => {
                                        IrExpr::new(narrowed.clone(), base.kind)
                                    }
                                    UnionRepr::TaggedBox(_) => IrExpr::new(
                                        narrowed.clone(),
                                        IrExprKind::UnionUnbox {
                                            expr: Box::new(base),
                                            target_ty: narrowed.clone(),
                                        },
                                    ),
                                    _ => base,
                                };
                                return Some((vname, narrowed, expr));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    // ========================================================================
    // Expression Lowering
    // ========================================================================

    fn lower_expr(
        &mut self,
        expr: &'a Expression<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        match expr {
            Expression::ParenthesizedExpression(p) => self.lower_expr(&p.expression, contextual),
            Expression::NumericLiteral(n) => {
                Ok(IrExpr::new(IrType::Number, IrExprKind::Number(n.value)))
            }
            Expression::BooleanLiteral(b) => {
                Ok(IrExpr::new(IrType::Boolean, IrExprKind::Bool(b.value)))
            }
            Expression::StringLiteral(s) => {
                let text = s.value.as_str().unwrap_or("").to_string();
                Ok(IrExpr::new(
                    IrType::Literal(LiteralType::String(text.clone())),
                    IrExprKind::String(text),
                ))
            }
            Expression::BigIntLiteral(b) => {
                let raw = b.value.as_str().trim_end_matches('n').replace('_', "");
                let val = raw.parse::<i64>().unwrap_or(0);
                Ok(IrExpr::new(IrType::BigInt, IrExprKind::BigInt(val)))
            }
            Expression::NullLiteral(_) => Ok(IrExpr::new(IrType::Null, IrExprKind::Null)),
            Expression::ThisExpression(t) => {
                if let Some(binding) = self.lookup_value("this") {
                    self.binding_to_expr(&binding, t.span.start)
                } else {
                    Err(self.err_type(t.span.start, "'this' used outside class method"))
                }
            }
            Expression::Identifier(id) => self.lower_ident(id),
            Expression::TemplateLiteral(tl) => {
                let mut acc = IrExpr::new(
                    IrType::String,
                    IrExprKind::String(
                        tl.quasis
                            .first()
                            .and_then(|q| q.value.cooked.as_ref())
                            .and_then(|c| c.as_str())
                            .map(|c| c.to_string())
                            .unwrap_or_default(),
                    ),
                );
                for (i, e) in tl.expressions.iter().enumerate() {
                    let lowered = self.lower_expr(e, None)?;
                    let as_str = if lowered.ty.is_string_like() {
                        lowered
                    } else {
                        IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(lowered)))
                    };
                    acc = IrExpr::new(
                        IrType::String,
                        IrExprKind::StringConcat(Box::new(acc), Box::new(as_str)),
                    );
                    if let Some(q) = tl.quasis.get(i + 1) {
                        let text = q
                            .value
                            .cooked
                            .as_ref()
                            .and_then(|c| c.as_str())
                            .map(|c| c.to_string())
                            .unwrap_or_default();
                        if !text.is_empty() {
                            acc = IrExpr::new(
                                IrType::String,
                                IrExprKind::StringConcat(
                                    Box::new(acc),
                                    Box::new(IrExpr::new(IrType::String, IrExprKind::String(text))),
                                ),
                            );
                        }
                    }
                }
                Ok(acc)
            }
            Expression::TSAsExpression(a) => {
                let target = self.resolve_ts_type(&a.type_annotation)?;
                let inner = self.lower_expr(&a.expression, Some(&target))?;
                if matches!(inner.ty, IrType::Union(_)) && !matches!(target, IrType::Union(_)) {
                    if let IrType::Union(vs) = &inner.ty {
                        match IrType::union_repr(vs) {
                            UnionRepr::TaggedBox(_) => {
                                return Ok(IrExpr::new(
                                    target.clone(),
                                    IrExprKind::UnionUnbox {
                                        expr: Box::new(inner),
                                        target_ty: target,
                                    },
                                ));
                            }
                            _ => return Ok(IrExpr::new(target, inner.kind)),
                        }
                    }
                }
                self.coerce_expr(inner, &target, a.span.start)
            }
            Expression::TSTypeAssertion(a) => {
                let target = self.resolve_ts_type(&a.type_annotation)?;
                let inner = self.lower_expr(&a.expression, Some(&target))?;
                self.coerce_expr(inner, &target, a.span.start)
            }
            Expression::TSSatisfiesExpression(a) => {
                let target = self.resolve_ts_type(&a.type_annotation)?;
                let inner = self.lower_expr(&a.expression, Some(&target))?;
                if !inner.ty.is_assignable_to(&target, &|x, y| self.is_subclass(x, y)) {
                    return Err(self.err_type(
                        a.span.start,
                        format!(
                            "expression of type '{}' does not satisfy '{}'",
                            inner.ty.display_name(),
                            target.display_name()
                        ),
                    ));
                }
                Ok(inner)
            }
            Expression::TSNonNullExpression(a) => {
                let inner = self.lower_expr(&a.expression, contextual)?;
                let narrowed = inner.ty.non_nullable();
                if let IrType::Union(vs) = &inner.ty {
                    if matches!(IrType::union_repr(vs), UnionRepr::TaggedBox(_)) {
                        return Ok(IrExpr::new(
                            narrowed.clone(),
                            IrExprKind::UnionUnbox {
                                expr: Box::new(inner),
                                target_ty: narrowed,
                            },
                        ));
                    }
                }
                Ok(IrExpr::new(narrowed, inner.kind))
            }
            Expression::UnaryExpression(u) => self.lower_unary(u),
            Expression::UpdateExpression(u) => self.lower_update(u),
            Expression::BinaryExpression(b) => self.lower_binary(b),
            Expression::LogicalExpression(l) => self.lower_logical(l, contextual),
            Expression::ConditionalExpression(c) => {
                let cond = self.lower_expr(&c.test, None)?;
                let then_e = self.lower_expr(&c.consequent, contextual)?;
                let else_e = self.lower_expr(&c.alternate, contextual)?;
                let res_ty = if let Some(ctx) = contextual {
                    ctx.clone()
                } else if then_e.ty.widen() == else_e.ty.widen() {
                    then_e.ty.widen()
                } else {
                    IrType::union(vec![then_e.ty.widen(), else_e.ty.widen()])
                };
                let t2 = self.coerce_expr(then_e, &res_ty, c.consequent.span().start)?;
                let e2 = self.coerce_expr(else_e, &res_ty, c.alternate.span().start)?;
                Ok(IrExpr::new(
                    res_ty,
                    IrExprKind::Conditional {
                        cond: Box::new(cond),
                        then_expr: Box::new(t2),
                        else_expr: Box::new(e2),
                    },
                ))
            }
            Expression::SequenceExpression(s) => {
                let mut items = Vec::new();
                for (i, e) in s.expressions.iter().enumerate() {
                    let ctx = if i + 1 == s.expressions.len() {
                        contextual
                    } else {
                        None
                    };
                    items.push(self.lower_expr(e, ctx)?);
                }
                let ty = items.last().map(|e| e.ty.clone()).unwrap_or(IrType::Void);
                Ok(IrExpr::new(ty, IrExprKind::Sequence(items)))
            }
            Expression::AssignmentExpression(a) => self.lower_assignment(a),
            Expression::ArrayExpression(arr) => self.lower_array_lit(arr, contextual),
            Expression::ObjectExpression(obj) => self.lower_object_lit(obj, contextual),
            Expression::StaticMemberExpression(m) => self.lower_static_member(m),
            Expression::ComputedMemberExpression(m) => self.lower_computed_member(m),
            Expression::ChainExpression(c) => self.lower_chain(c),
            Expression::CallExpression(c) => self.lower_call(c),
            Expression::NewExpression(n) => self.lower_new(n),
            Expression::ArrowFunctionExpression(af) => self.lower_arrow(af, contextual),
            Expression::FunctionExpression(f) => self.lower_nested_closure(
                &f.params,
                f.return_type.as_deref(),
                f.body.as_deref(),
                None,
                contextual,
                f.span.start,
            ),
            Expression::AwaitExpression(a) => self.lower_expr(&a.argument, contextual),
            other => Err(CompilerError::Unsupported {
                loc: self.loc(self.cur_module, other.span().start),
                message: "unsupported expression syntax".to_string(),
            }),
        }
    }

    fn lower_ident(&mut self, id: &IdentifierReference<'_>) -> CompilerResult<IrExpr> {
        let name = id.name.as_str();
        match name {
            "undefined" => return Ok(IrExpr::new(IrType::Undefined, IrExprKind::Undefined)),
            "NaN" => return Ok(IrExpr::new(IrType::Number, IrExprKind::Number(f64::NAN))),
            "Infinity" => {
                return Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::Number(f64::INFINITY),
                ))
            }
            _ => {}
        }
        if let Some(binding) = self.lookup_value_with_capture(name) {
            return self.binding_to_expr(&binding, id.span.start);
        }
        Err(self.err_type(id.span.start, format!("undefined identifier '{name}'")))
    }

    fn binding_to_expr(&mut self, binding: &ValueBinding, offset: u32) -> CompilerResult<IrExpr> {
        match binding {
            ValueBinding::Local(idx, ty) => Ok(IrExpr::new(ty.clone(), IrExprKind::LocalGet(*idx))),
            ValueBinding::Global(gid, ty) => {
                Ok(IrExpr::new(ty.clone(), IrExprKind::GlobalGet(*gid)))
            }
            ValueBinding::Capture {
                env_local,
                offset: off,
                ty,
            } => Ok(IrExpr::new(
                ty.clone(),
                IrExprKind::FieldGet {
                    object: Box::new(IrExpr::new(IrType::Int32, IrExprKind::LocalGet(*env_local))),
                    offset: *off,
                },
            )),
            ValueBinding::Function(fid, sig) => {
                // Wrap plain top-level function as a closure value `[table_idx, 0]`!
                let wrap_fid = self.ensure_fn_closure_wrapper(*fid, sig);
                Ok(IrExpr::new(
                    IrType::Function(sig.clone()),
                    IrExprKind::MakeClosure {
                        func: wrap_fid,
                        captures: vec![],
                        env_size: 0,
                    },
                ))
            }
            _ => Err(self.err_type(offset, "identifier cannot be used as a runtime value here")),
        }
    }

    fn ensure_fn_closure_wrapper(&mut self, target_fid: FuncId, sig: &FnSig) -> FuncId {
        if let Some(&w) = self.fn_wrapper_cache.get(&target_fid) {
            return w;
        }
        let wid = self.functions.len();
        let mut params = vec![("__env".to_string(), IrType::Int32)];
        let mut call_args = Vec::new();
        for (i, p) in sig.params.iter().enumerate() {
            params.push((p.name.clone(), p.ty.clone()));
            call_args.push(IrExpr::new(
                p.ty.clone(),
                IrExprKind::LocalGet(1 + i as u32),
            ));
        }
        let call = IrExpr::new(
            (*sig.ret).clone(),
            IrExprKind::Call {
                func: target_fid,
                args: call_args,
            },
        );
        let body = if sig.ret.wasm_val_type().is_some() {
            vec![IrStmt::Return(Some(call))]
        } else {
            vec![IrStmt::Expr(call)]
        };
        self.functions.push(IrFunction {
            id: wid,
            name: format!("__clos_wrap_{target_fid}"),
            params,
            ret: (*sig.ret).clone(),
            locals: Vec::new(),
            body,
            is_closure: true,
            env_layout: None,
        });
        self.fn_wrapper_cache.insert(target_fid, wid);
        wid
    }

    fn lookup_value(&self, name: &str) -> Option<ValueBinding> {
        // 1. Current function scope (only innermost)
        if let Some(cur) = self.fn_stack.last() {
            if let Some(b) = cur.lookup(name) {
                return Some(b);
            }
        }
        self.lookup_module_value(self.cur_module, name)
    }

    /// Looks up a value, automatically capturing locals from enclosing functions for nested closures!
    fn lookup_value_with_capture(&mut self, name: &str) -> Option<ValueBinding> {
        if let Some(cur) = self.fn_stack.last() {
            if let Some(b) = cur.lookup(name) {
                return Some(b);
            }
            if let Some(&(off, ref ty)) = cur.capture_map.get(name) {
                if let Some(env_l) = cur.env_local {
                    return Some(ValueBinding::Capture {
                        env_local: env_l,
                        offset: off,
                        ty: ty.clone(),
                    });
                }
            }
        }
        // Check enclosing function scopes (only if current function has an env_local -> closure!)
        let cur_env = self.fn_stack.last().and_then(|s| s.env_local);
        if let Some(env_local) = cur_env {
            let depth = self.fn_stack.len();
            if depth >= 2 {
                // Search immediate parent function scope
                if let Some(parent_binding) = self.fn_stack[depth - 2].lookup(name) {
                    let ty = binding_type(&parent_binding);
                    let cur = self.fn_stack.last_mut().unwrap();
                    let next_off = cur
                        .captures
                        .iter()
                        .fold(0u32, |acc, (_, t, _)| {
                            let (sz, al) = t.mem_size_align();
                            align_up(acc, al) + sz
                        });
                    let (_, al) = ty.mem_size_align();
                    let off = align_up(next_off, al);
                    cur.captures
                        .push((name.to_string(), ty.clone(), parent_binding));
                    cur.capture_map.insert(name.to_string(), (off, ty.clone()));
                    return Some(ValueBinding::Capture {
                        env_local,
                        offset: off,
                        ty,
                    });
                }
            }
        }
        self.lookup_module_value(self.cur_module, name)
    }

    fn lookup_module_value(&self, mid: ModuleId, name: &str) -> Option<ValueBinding> {
        let tbl = &self.mod_tables[mid];
        if let Some((gid, ty, _)) = tbl.globals.get(name) {
            return Some(ValueBinding::Global(*gid, ty.clone()));
        }
        if let Some((fid, sig)) = tbl.fn_ids.get(name) {
            return Some(ValueBinding::Function(*fid, sig.clone()));
        }
        if tbl.fn_asts.contains_key(name) {
            return Some(ValueBinding::GenericFunction(mid, name.to_string()));
        }
        if let Some(&cid) = tbl.classes.get(name) {
            return Some(ValueBinding::Class(cid));
        }
        if let Some(&eid) = tbl.enums.get(name) {
            return Some(ValueBinding::Enum(eid));
        }
        if let Some(imp) = tbl.imports.get(name) {
            return match imp {
                ImportTarget::Namespace(dep) => Some(ValueBinding::Namespace(*dep)),
                ImportTarget::Named {
                    module: dep,
                    export_name,
                } => self.lookup_module_export_value(*dep, export_name),
            };
        }
        None
    }

    fn lookup_module_export_value(&self, mid: ModuleId, export_name: &str) -> Option<ValueBinding> {
        if let Some(ExportTarget::ReExportNamespace(dep)) =
            self.mod_tables[mid].exports.get(export_name)
        {
            return Some(ValueBinding::Namespace(*dep));
        }
        let (orig_m, orig_n) =
            self.resolve_export_origin(mid, export_name, &mut HashSet::new())?;
        if orig_n == "default" {
            if let Some((gid, ty)) = &self.mod_tables[orig_m].default_export_global {
                return Some(ValueBinding::Global(*gid, ty.clone()));
            }
        }
        self.lookup_module_value(orig_m, &orig_n)
    }

    fn lower_unary(&mut self, u: &'a UnaryExpression<'a>) -> CompilerResult<IrExpr> {
        match u.operator {
            UnaryOperator::UnaryNegation => {
                let e = self.lower_expr(&u.argument, None)?;
                let ty = e.ty.widen();
                Ok(IrExpr::new(
                    ty,
                    IrExprKind::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(e),
                    },
                ))
            }
            UnaryOperator::UnaryPlus => {
                let e = self.lower_expr(&u.argument, None)?;
                if e.ty.is_string_like() {
                    Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ParseFloat(Box::new(e)),
                    ))
                } else {
                    Ok(e)
                }
            }
            UnaryOperator::LogicalNot => {
                let e = self.lower_expr(&u.argument, None)?;
                Ok(IrExpr::new(
                    IrType::Boolean,
                    IrExprKind::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(e),
                    },
                ))
            }
            UnaryOperator::BitwiseNot => {
                let e = self.lower_expr(&u.argument, None)?;
                let ty = e.ty.widen();
                Ok(IrExpr::new(
                    ty,
                    IrExprKind::Unary {
                        op: UnaryOp::BitNot,
                        expr: Box::new(e),
                    },
                ))
            }
            UnaryOperator::Typeof => {
                let e = self.lower_expr(&u.argument, None)?;
                Ok(IrExpr::new(IrType::String, IrExprKind::TypeOf(Box::new(e))))
            }
            UnaryOperator::Void => {
                let e = self.lower_expr(&u.argument, None)?;
                Ok(IrExpr::new(
                    IrType::Undefined,
                    IrExprKind::Sequence(vec![
                        e,
                        IrExpr::new(IrType::Undefined, IrExprKind::Undefined),
                    ]),
                ))
            }
            UnaryOperator::Delete => Err(self.err_type(
                u.span.start,
                "'delete' operator is not supported on statically-typed Solid objects",
            )),
        }
    }

    fn lower_update(&mut self, u: &'a UpdateExpression<'a>) -> CompilerResult<IrExpr> {
        let delta = match u.operator {
            UpdateOperator::Increment => 1.0,
            UpdateOperator::Decrement => -1.0,
        };
        let target_e = match &u.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let binding = self.lookup_value(name).ok_or_else(|| {
                    self.err_type(id.span.start, format!("undefined identifier '{name}'"))
                })?;
                let get_e = self.binding_to_expr(&binding, id.span.start)?;
                let new_val = IrExpr::new(
                    IrType::Number,
                    IrExprKind::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(get_e.clone()),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(delta))),
                    },
                );
                let set_e = match binding {
                    ValueBinding::Local(idx, _) => {
                        IrExpr::new(IrType::Number, IrExprKind::LocalSet(idx, Box::new(new_val)))
                    }
                    ValueBinding::Global(gid, _) => {
                        IrExpr::new(IrType::Number, IrExprKind::GlobalSet(gid, Box::new(new_val)))
                    }
                    _ => return Err(self.err_type(u.span.start, "invalid update target")),
                };
                if u.prefix {
                    set_e
                } else {
                    let old_loc = self
                        .fn_stack
                        .last_mut()
                        .unwrap()
                        .alloc_local("__post", IrType::Number);
                    IrExpr::new(
                        IrType::Number,
                        IrExprKind::Sequence(vec![
                            IrExpr::new(
                                IrType::Number,
                                IrExprKind::LocalSet(old_loc, Box::new(get_e)),
                            ),
                            set_e,
                            IrExpr::new(IrType::Number, IrExprKind::LocalGet(old_loc)),
                        ]),
                    )
                }
            }
            SimpleAssignmentTarget::StaticMemberExpression(mem) => {
                let obj = self.lower_expr(&mem.object, None)?;
                let fname = mem.property.name.as_str();
                let (foff, fty) = self.resolve_field_offset(&obj.ty, fname, mem.span.start)?;
                let obj_loc = self
                    .fn_stack
                    .last_mut()
                    .unwrap()
                    .alloc_local("__upd_obj", obj.ty.clone());
                let cur_val = IrExpr::new(
                    fty.clone(),
                    IrExprKind::FieldGet {
                        object: Box::new(IrExpr::new(obj.ty.clone(), IrExprKind::LocalGet(obj_loc))),
                        offset: foff,
                    },
                );
                let next_val = IrExpr::new(
                    IrType::Number,
                    IrExprKind::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(cur_val.clone()),
                        right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(delta))),
                    },
                );
                let set_e = IrExpr::new(
                    IrType::Number,
                    IrExprKind::FieldSet {
                        object: Box::new(IrExpr::new(obj.ty.clone(), IrExprKind::LocalGet(obj_loc))),
                        offset: foff,
                        value: Box::new(next_val),
                    },
                );
                if u.prefix {
                    IrExpr::new(
                        IrType::Number,
                        IrExprKind::Sequence(vec![
                            IrExpr::new(obj.ty.clone(), IrExprKind::LocalSet(obj_loc, Box::new(obj))),
                            set_e,
                        ]),
                    )
                } else {
                    let old_loc = self
                        .fn_stack
                        .last_mut()
                        .unwrap()
                        .alloc_local("__post", IrType::Number);
                    IrExpr::new(
                        IrType::Number,
                        IrExprKind::Sequence(vec![
                            IrExpr::new(obj.ty.clone(), IrExprKind::LocalSet(obj_loc, Box::new(obj))),
                            IrExpr::new(
                                IrType::Number,
                                IrExprKind::LocalSet(old_loc, Box::new(cur_val)),
                            ),
                            set_e,
                            IrExpr::new(IrType::Number, IrExprKind::LocalGet(old_loc)),
                        ]),
                    )
                }
            }
            _ => return Err(self.err_type(u.span.start, "unsupported update target")),
        };
        Ok(target_e)
    }

    fn lower_binary(&mut self, b: &'a BinaryExpression<'a>) -> CompilerResult<IrExpr> {
        if b.operator == BinaryOperator::Instanceof {
            let lhs = self.lower_expr(&b.left, None)?;
            if let Expression::Identifier(id) = &b.right {
                if let Some(ValueBinding::Class(cid)) = self.lookup_value(id.name.as_str()) {
                    let valid = self.all_subclasses(cid);
                    return Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::InstanceOf {
                            expr: Box::new(lhs),
                            valid_class_ids: valid,
                        },
                    ));
                }
            }
            return Err(self.err_type(b.right.span().start, "instanceof expects a class name"));
        }

        let lhs = self.lower_expr(&b.left, None)?;
        let rhs = self.lower_expr(&b.right, None)?;

        // String concatenation with `+`
        if b.operator == BinaryOperator::Addition
            && (lhs.ty.is_string_like() || rhs.ty.is_string_like())
        {
            let ls = if lhs.ty.is_string_like() {
                lhs
            } else {
                IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(lhs)))
            };
            let rs = if rhs.ty.is_string_like() {
                rhs
            } else {
                IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(rhs)))
            };
            return Ok(IrExpr::new(
                IrType::String,
                IrExprKind::StringConcat(Box::new(ls), Box::new(rs)),
            ));
        }

        // Null/undefined comparisons on unions
        if matches!(
            b.operator,
            BinaryOperator::StrictEquality
                | BinaryOperator::Equality
                | BinaryOperator::StrictInequality
                | BinaryOperator::Inequality
        ) {
            let is_eq = matches!(
                b.operator,
                BinaryOperator::StrictEquality | BinaryOperator::Equality
            );
            if let Some(res) = self.try_lower_nullish_eq(&lhs, &rhs, is_eq) {
                return Ok(res);
            }
        }

        let op = match b.operator {
            BinaryOperator::Addition => BinaryOp::Add,
            BinaryOperator::Subtraction => BinaryOp::Sub,
            BinaryOperator::Multiplication => BinaryOp::Mul,
            BinaryOperator::Division => BinaryOp::Div,
            BinaryOperator::Remainder => BinaryOp::Rem,
            BinaryOperator::Exponential => BinaryOp::Pow,
            BinaryOperator::BitwiseAnd => BinaryOp::BitAnd,
            BinaryOperator::BitwiseOR => BinaryOp::BitOr,
            BinaryOperator::BitwiseXOR => BinaryOp::BitXor,
            BinaryOperator::ShiftLeft => BinaryOp::Shl,
            BinaryOperator::ShiftRight => BinaryOp::Shr,
            BinaryOperator::ShiftRightZeroFill => BinaryOp::Ushr,
            BinaryOperator::Equality | BinaryOperator::StrictEquality => BinaryOp::Eq,
            BinaryOperator::Inequality | BinaryOperator::StrictInequality => BinaryOp::Neq,
            BinaryOperator::LessThan => BinaryOp::Lt,
            BinaryOperator::LessEqualThan => BinaryOp::Le,
            BinaryOperator::GreaterThan => BinaryOp::Gt,
            BinaryOperator::GreaterEqualThan => BinaryOp::Ge,
            _ => {
                return Err(self.err_type(b.span.start, "unsupported binary operator"));
            }
        };

        let res_ty = match op {
            BinaryOp::Eq
            | BinaryOp::Neq
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => IrType::Boolean,
            _ => lhs.ty.widen(),
        };

        Ok(IrExpr::new(
            res_ty,
            IrExprKind::Binary {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
            },
        ))
    }

    fn try_lower_nullish_eq(&self, lhs: &IrExpr, rhs: &IrExpr, is_eq: bool) -> Option<IrExpr> {
        let (union_e, other_is_nullish) = if rhs.ty.is_nullish() {
            (lhs, true)
        } else if lhs.ty.is_nullish() {
            (rhs, true)
        } else {
            return None;
        };
        if !other_is_nullish {
            return None;
        }
        if let IrType::Union(vs) = &union_e.ty {
            match IrType::union_repr(vs) {
                UnionRepr::NullablePtr(_) => {
                    let op = if is_eq { BinaryOp::Eq } else { BinaryOp::Neq };
                    return Some(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op,
                            left: Box::new(union_e.clone()),
                            right: Box::new(IrExpr::new(IrType::Null, IrExprKind::Null)),
                        },
                    ));
                }
                UnionRepr::TaggedBox(variants) => {
                    let null_tags: Vec<i32> = variants
                        .iter()
                        .enumerate()
                        .filter(|(_, v)| v.is_nullish())
                        .map(|(i, _)| i as i32)
                        .collect();
                    let tag_e = IrExpr::new(IrType::Int32, IrExprKind::UnionTag(Box::new(union_e.clone())));
                    // Check tag == -1 (null ptr) || tag in null_tags
                    let mut is_null_e = IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Eq,
                            left: Box::new(tag_e.clone()),
                            right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(-1))),
                        },
                    );
                    for nt in null_tags {
                        let cmp = IrExpr::new(
                            IrType::Boolean,
                            IrExprKind::Binary {
                                op: BinaryOp::Eq,
                                left: Box::new(tag_e.clone()),
                                right: Box::new(IrExpr::new(IrType::Int32, IrExprKind::Int32(nt))),
                            },
                        );
                        is_null_e = IrExpr::new(
                            IrType::Boolean,
                            IrExprKind::Logical {
                                op: LogicalOp::Or,
                                left: Box::new(is_null_e),
                                right: Box::new(cmp),
                            },
                        );
                    }
                    if is_eq {
                        return Some(is_null_e);
                    } else {
                        return Some(IrExpr::new(
                            IrType::Boolean,
                            IrExprKind::Unary {
                                op: UnaryOp::Not,
                                expr: Box::new(is_null_e),
                            },
                        ));
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn lower_logical(
        &mut self,
        l: &'a LogicalExpression<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        let lhs = self.lower_expr(&l.left, None)?;
        if l.operator == LogicalOperator::Coalesce {
            // Nullish coalescing `a ?? b`
            let non_null_ty = lhs.ty.non_nullable();
            let rhs = self.lower_expr(&l.right, Some(&non_null_ty))?;
            let res_ty = if let Some(c) = contextual {
                c.clone()
            } else {
                rhs.ty.widen()
            };
            let tmp = self
                .fn_stack
                .last_mut()
                .unwrap()
                .alloc_local("__nc", lhs.ty.clone());
            let tmp_get = IrExpr::new(lhs.ty.clone(), IrExprKind::LocalGet(tmp));
            let is_nullish = self
                .try_lower_nullish_eq(
                    &tmp_get,
                    &IrExpr::new(IrType::Null, IrExprKind::Null),
                    true,
                )
                .unwrap_or_else(|| {
                    IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Bool(lhs.ty.is_nullish()),
                    )
                });
            let unwrapped = if let IrType::Union(vs) = &lhs.ty {
                if matches!(IrType::union_repr(vs), UnionRepr::TaggedBox(_)) {
                    IrExpr::new(
                        res_ty.clone(),
                        IrExprKind::UnionUnbox {
                            expr: Box::new(tmp_get),
                            target_ty: res_ty.clone(),
                        },
                    )
                } else {
                    IrExpr::new(res_ty.clone(), tmp_get.kind)
                }
            } else {
                tmp_get
            };
            let rhs_c = self.coerce_expr(rhs, &res_ty, l.right.span().start)?;
            return Ok(IrExpr::new(
                res_ty.clone(),
                IrExprKind::Sequence(vec![
                    IrExpr::new(lhs.ty.clone(), IrExprKind::LocalSet(tmp, Box::new(lhs))),
                    IrExpr::new(
                        res_ty,
                        IrExprKind::Conditional {
                            cond: Box::new(is_nullish),
                            then_expr: Box::new(rhs_c),
                            else_expr: Box::new(unwrapped),
                        },
                    ),
                ]),
            ));
        }
        let rhs = self.lower_expr(&l.right, contextual)?;
        let op = match l.operator {
            LogicalOperator::And => LogicalOp::And,
            LogicalOperator::Or => LogicalOp::Or,
            LogicalOperator::Coalesce => unreachable!(),
        };
        let res_ty = if lhs.ty.is_boolean_like() && rhs.ty.is_boolean_like() {
            IrType::Boolean
        } else {
            rhs.ty.widen()
        };
        Ok(IrExpr::new(
            res_ty,
            IrExprKind::Logical {
                op,
                left: Box::new(lhs),
                right: Box::new(rhs),
            },
        ))
    }

    fn lower_assignment(&mut self, a: &'a AssignmentExpression<'a>) -> CompilerResult<IrExpr> {
        let compound_op = match a.operator {
            AssignmentOperator::Assign => None,
            AssignmentOperator::Addition => Some(BinaryOp::Add),
            AssignmentOperator::Subtraction => Some(BinaryOp::Sub),
            AssignmentOperator::Multiplication => Some(BinaryOp::Mul),
            AssignmentOperator::Division => Some(BinaryOp::Div),
            AssignmentOperator::Remainder => Some(BinaryOp::Rem),
            AssignmentOperator::Exponential => Some(BinaryOp::Pow),
            AssignmentOperator::BitwiseAnd => Some(BinaryOp::BitAnd),
            AssignmentOperator::BitwiseOR => Some(BinaryOp::BitOr),
            AssignmentOperator::BitwiseXOR => Some(BinaryOp::BitXor),
            AssignmentOperator::ShiftLeft => Some(BinaryOp::Shl),
            AssignmentOperator::ShiftRight => Some(BinaryOp::Shr),
            AssignmentOperator::ShiftRightZeroFill => Some(BinaryOp::Ushr),
            _ => None,
        };

        match &a.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let name = id.name.as_str();
                let binding = self.lookup_value(name).ok_or_else(|| {
                    self.err_type(id.span.start, format!("undefined identifier '{name}'"))
                })?;
                let target_ty = binding_type(&binding);
                let rhs = self.lower_expr(&a.right, Some(&target_ty))?;
                let value = if let Some(bop) = compound_op {
                    let cur = self.binding_to_expr(&binding, id.span.start)?;
                    if bop == BinaryOp::Add && target_ty.is_string_like() {
                        let rs = if rhs.ty.is_string_like() {
                            rhs
                        } else {
                            IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(rhs)))
                        };
                        IrExpr::new(
                            IrType::String,
                            IrExprKind::StringConcat(Box::new(cur), Box::new(rs)),
                        )
                    } else {
                        IrExpr::new(
                            target_ty.clone(),
                            IrExprKind::Binary {
                                op: bop,
                                left: Box::new(cur),
                                right: Box::new(rhs),
                            },
                        )
                    }
                } else {
                    self.coerce_expr(rhs, &target_ty, a.right.span().start)?
                };
                match binding {
                    ValueBinding::Local(idx, _) => {
                        Ok(IrExpr::new(target_ty, IrExprKind::LocalSet(idx, Box::new(value))))
                    }
                    ValueBinding::Global(gid, _) => {
                        Ok(IrExpr::new(target_ty, IrExprKind::GlobalSet(gid, Box::new(value))))
                    }
                    _ => Err(self.err_type(a.span.start, "cannot assign to immutable binding")),
                }
            }
            AssignmentTarget::StaticMemberExpression(mem) => {
                let fname = mem.property.name.as_str();
                // Check static class field assignment `ClassName.field = val`
                if let Expression::Identifier(cid_ident) = &mem.object {
                    if let Some(ValueBinding::Class(cid)) =
                        self.lookup_value(cid_ident.name.as_str())
                    {
                        if let Some(&(gid, ref fty)) =
                            self.classes[cid].static_fields.get(fname).cloned().as_ref()
                        {
                            let rhs = self.lower_expr(&a.right, Some(fty))?;
                            let val = if let Some(bop) = compound_op {
                                IrExpr::new(
                                    fty.clone(),
                                    IrExprKind::Binary {
                                        op: bop,
                                        left: Box::new(IrExpr::new(
                                            fty.clone(),
                                            IrExprKind::GlobalGet(gid),
                                        )),
                                        right: Box::new(rhs),
                                    },
                                )
                            } else {
                                self.coerce_expr(rhs, fty, a.right.span().start)?
                            };
                            return Ok(IrExpr::new(
                                fty.clone(),
                                IrExprKind::GlobalSet(gid, Box::new(val)),
                            ));
                        }
                    }
                }
                let obj = self.lower_expr(&mem.object, None)?;
                let (foff, fty) = self.resolve_field_offset(&obj.ty, fname, mem.span.start)?;
                let rhs = self.lower_expr(&a.right, Some(&fty))?;
                let val = if let Some(bop) = compound_op {
                    let cur = IrExpr::new(
                        fty.clone(),
                        IrExprKind::FieldGet {
                            object: Box::new(obj.clone()),
                            offset: foff,
                        },
                    );
                    IrExpr::new(
                        fty.clone(),
                        IrExprKind::Binary {
                            op: bop,
                            left: Box::new(cur),
                            right: Box::new(rhs),
                        },
                    )
                } else {
                    self.coerce_expr(rhs, &fty, a.right.span().start)?
                };
                Ok(IrExpr::new(
                    fty,
                    IrExprKind::FieldSet {
                        object: Box::new(obj),
                        offset: foff,
                        value: Box::new(val),
                    },
                ))
            }
            AssignmentTarget::ComputedMemberExpression(mem) => {
                let arr = self.lower_expr(&mem.object, None)?;
                let idx = self.lower_expr(&mem.expression, None)?;
                let IrType::Array(elem_ty) = arr.ty.clone() else {
                    return Err(self.err_type(mem.span.start, "indexed assignment requires an array"));
                };
                let rhs = self.lower_expr(&a.right, Some(&elem_ty))?;
                let val = if let Some(bop) = compound_op {
                    let cur = IrExpr::new(
                        (*elem_ty).clone(),
                        IrExprKind::ArrayGet {
                            array: Box::new(arr.clone()),
                            index: Box::new(idx.clone()),
                            elem_ty: (*elem_ty).clone(),
                        },
                    );
                    IrExpr::new(
                        (*elem_ty).clone(),
                        IrExprKind::Binary {
                            op: bop,
                            left: Box::new(cur),
                            right: Box::new(rhs),
                        },
                    )
                } else {
                    self.coerce_expr(rhs, &elem_ty, a.right.span().start)?
                };
                Ok(IrExpr::new(
                    (*elem_ty).clone(),
                    IrExprKind::ArraySet {
                        array: Box::new(arr),
                        index: Box::new(idx),
                        value: Box::new(val),
                        elem_ty: *elem_ty,
                    },
                ))
            }
            _ => Err(self.err_type(a.span.start, "unsupported assignment target")),
        }
    }

    fn lower_array_lit(
        &mut self,
        arr: &'a ArrayExpression<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        // Tuple literal when contextual type is a Tuple
        if let Some(IrType::Tuple(t_elems)) = contextual {
            let layout = IrType::tuple_layout(t_elems);
            let mut fields = Vec::new();
            for (i, el) in arr.elements.iter().enumerate() {
                let Some(e) = el.as_expression() else {
                    continue;
                };
                let target_t = t_elems.get(i).ok_or_else(|| {
                    self.err_type(e.span().start, "too many elements for tuple type")
                })?;
                let lowered = self.lower_expr(e, Some(target_t))?;
                let coerced = self.coerce_expr(lowered, target_t, e.span().start)?;
                fields.push((layout.fields[i].offset, target_t.clone(), coerced));
            }
            return Ok(IrExpr::new(
                IrType::Tuple(t_elems.clone()),
                IrExprKind::ObjectLit { layout, fields },
            ));
        }

        let ctx_elem = match contextual {
            Some(IrType::Array(et)) => Some((**et).clone()),
            _ => None,
        };

        if arr.elements.is_empty() {
            let Some(et) = ctx_elem else {
                return Err(self.err_any(
                    arr.span.start,
                    "empty array literal '[]' requires a type annotation (implicit 'any[]' is forbidden)",
                ));
            };
            return Ok(IrExpr::new(
                IrType::Array(Box::new(et.clone())),
                IrExprKind::ArrayLit {
                    elem_ty: et,
                    elements: vec![],
                },
            ));
        }

        let mut has_spread = false;
        for el in &arr.elements {
            if matches!(el, ArrayExpressionElement::SpreadElement(_)) {
                has_spread = true;
                break;
            }
        }

        if has_spread {
            // Lower `[...a, x, ...b]` via ArrayConcat
            let mut acc: Option<(IrExpr, IrType)> = None;
            for el in &arr.elements {
                match el {
                    ArrayExpressionElement::SpreadElement(sp) => {
                        let part = self.lower_expr(&sp.argument, contextual)?;
                        let IrType::Array(et) = part.ty.clone() else {
                            return Err(self.err_type(sp.span.start, "spread expects an array"));
                        };
                        acc = match acc {
                            None => Some((part, *et)),
                            Some((prev, prev_et)) => Some((
                                IrExpr::new(
                                    IrType::Array(Box::new(prev_et.clone())),
                                    IrExprKind::ArrayConcat {
                                        left: Box::new(prev),
                                        right: Box::new(part),
                                        elem_ty: prev_et.clone(),
                                    },
                                ),
                                prev_et,
                            )),
                        };
                    }
                    other => {
                        if let Some(e) = other.as_expression() {
                            let val = self.lower_expr(e, ctx_elem.as_ref())?;
                            let et = ctx_elem.clone().unwrap_or_else(|| val.ty.widen());
                            let single = IrExpr::new(
                                IrType::Array(Box::new(et.clone())),
                                IrExprKind::ArrayLit {
                                    elem_ty: et.clone(),
                                    elements: vec![val],
                                },
                            );
                            acc = match acc {
                                None => Some((single, et)),
                                Some((prev, prev_et)) => Some((
                                    IrExpr::new(
                                        IrType::Array(Box::new(prev_et.clone())),
                                        IrExprKind::ArrayConcat {
                                            left: Box::new(prev),
                                            right: Box::new(single),
                                            elem_ty: prev_et.clone(),
                                        },
                                    ),
                                    prev_et,
                                )),
                            };
                        }
                    }
                }
            }
            if let Some((expr, _)) = acc {
                return Ok(expr);
            }
        }

        let mut lowered = Vec::new();
        for el in &arr.elements {
            if let Some(e) = el.as_expression() {
                lowered.push(self.lower_expr(e, ctx_elem.as_ref())?);
            }
        }
        let elem_ty = ctx_elem.unwrap_or_else(|| {
            let tys: Vec<IrType> = lowered.iter().map(|e| e.ty.widen()).collect();
            IrType::union(tys)
        });
        let mut coerced = Vec::with_capacity(lowered.len());
        for e in lowered {
            coerced.push(self.coerce_expr(e, &elem_ty, arr.span.start)?);
        }
        Ok(IrExpr::new(
            IrType::Array(Box::new(elem_ty.clone())),
            IrExprKind::ArrayLit {
                elem_ty,
                elements: coerced,
            },
        ))
    }

    fn lower_object_lit(
        &mut self,
        obj: &'a ObjectExpression<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        let ctx_obj = match contextual {
            Some(IrType::Object(o)) => Some(o.clone()),
            Some(IrType::Union(vs)) => {
                // Find matching object variant in discriminated union
                let mut lit_hints: HashMap<String, String> = HashMap::new();
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        if let Some(k) = property_key_name(&p.key) {
                            if let Some(s) = eval_const_string(&p.value) {
                                lit_hints.insert(k, s);
                            }
                        }
                    }
                }
                vs.iter().find_map(|v| {
                    if let IrType::Object(o) = v {
                        let matches = lit_hints.iter().all(|(k, val)| {
                            matches!(
                                o.get(k).map(|f| &f.ty),
                                Some(IrType::Literal(LiteralType::String(s))) if s == val
                            ) || !matches!(
                                o.get(k).map(|f| &f.ty),
                                Some(IrType::Literal(LiteralType::String(_)))
                            )
                        });
                        if matches {
                            Some(o.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            }
            _ => None,
        };

        let mut field_vals: BTreeMap<String, (IrType, IrExpr)> = BTreeMap::new();
        for prop in &obj.properties {
            match prop {
                ObjectPropertyKind::ObjectProperty(p) => {
                    let Some(k) = property_key_name(&p.key) else {
                        continue;
                    };
                    let fctx = ctx_obj.as_ref().and_then(|o| o.get(&k)).map(|f| f.ty.clone());
                    let val = self.lower_expr(&p.value, fctx.as_ref())?;
                    let fty = match fctx {
                        Some(ref t) => t.clone(),
                        None => val.ty.clone(),
                    };
                    let coerced = self.coerce_expr(val, &fty, p.span.start)?;
                    field_vals.insert(k, (fty, coerced));
                }
                ObjectPropertyKind::SpreadProperty(sp) => {
                    let spread_e = self.lower_expr(&sp.argument, None)?;
                    let IrType::Object(so) = spread_e.ty.clone() else {
                        return Err(self.err_type(sp.span.start, "object spread expects an object"));
                    };
                    let slayout = so.layout();
                    let tmp = self
                        .fn_stack
                        .last_mut()
                        .unwrap()
                        .alloc_local("__spread", spread_e.ty.clone());
                    let mut first = true;
                    for fl in slayout.fields {
                        let obj_ref = if first {
                            first = false;
                            IrExpr::new(
                                spread_e.ty.clone(),
                                IrExprKind::LocalSet(tmp, Box::new(spread_e.clone())),
                            )
                        } else {
                            IrExpr::new(spread_e.ty.clone(), IrExprKind::LocalGet(tmp))
                        };
                        let get_f = IrExpr::new(
                            fl.ty.clone(),
                            IrExprKind::FieldGet {
                                object: Box::new(obj_ref),
                                offset: fl.offset,
                            },
                        );
                        field_vals.insert(fl.name, (fl.ty, get_f));
                    }
                }
                ObjectPropertyKind::MethodProperty(m) => {
                    let Some(k) = property_key_name(&m.key) else {
                        continue;
                    };
                    let fctx = ctx_obj.as_ref().and_then(|o| o.get(&k)).map(|f| f.ty.clone());
                    let clos = self.lower_nested_closure(
                        &m.value.params,
                        m.value.return_type.as_deref(),
                        m.value.body.as_deref(),
                        None,
                        fctx.as_ref(),
                        m.span.start,
                    )?;
                    field_vals.insert(k, (clos.ty.clone(), clos));
                }
            }
        }

        // Fill optional missing fields from contextual object type
        if let Some(ref co) = ctx_obj {
            for (k, f) in &co.fields {
                if !field_vals.contains_key(k) && f.optional {
                    let eff = IrType::union(vec![f.ty.clone(), IrType::Undefined]);
                    field_vals.insert(k.clone(), (eff.clone(), self.default_expr_for_type(&eff)));
                }
            }
        }

        let obj_ty = ObjectType::from_fields(field_vals.iter().map(|(k, (t, _))| ObjectField {
            name: k.clone(),
            ty: t.clone(),
            optional: false,
            readonly: false,
        }));
        let layout = obj_ty.layout();
        let mut init_fields = Vec::with_capacity(layout.fields.len());
        for fl in &layout.fields {
            if let Some((_, expr)) = field_vals.remove(&fl.name) {
                init_fields.push((fl.offset, fl.ty.clone(), expr));
            }
        }
        Ok(IrExpr::new(
            IrType::Object(obj_ty),
            IrExprKind::ObjectLit {
                layout,
                fields: init_fields,
            },
        ))
    }

    fn lower_static_member(&mut self, m: &'a StaticMemberExpression<'a>) -> CompilerResult<IrExpr> {
        let prop = m.property.name.as_str();

        // Special globals: Math.*, Number.*, process.argv
        if let Expression::Identifier(id) = &m.object {
            match id.name.as_str() {
                "Math" => {
                    let c = match prop {
                        "PI" => Some(std::f64::consts::PI),
                        "E" => Some(std::f64::consts::E),
                        "LN2" => Some(std::f64::consts::LN_2),
                        "LN10" => Some(std::f64::consts::LN_10),
                        "LOG2E" => Some(std::f64::consts::LOG2_E),
                        "LOG10E" => Some(std::f64::consts::LOG10_E),
                        "SQRT2" => Some(std::f64::consts::SQRT_2),
                        "SQRT1_2" => Some(std::f64::consts::FRAC_1_SQRT_2),
                        _ => None,
                    };
                    if let Some(v) = c {
                        return Ok(IrExpr::new(IrType::Number, IrExprKind::Number(v)));
                    }
                }
                "Number" => {
                    let c = match prop {
                        "MAX_VALUE" => Some(f64::MAX),
                        "MIN_VALUE" => Some(f64::MIN_POSITIVE),
                        "POSITIVE_INFINITY" => Some(f64::INFINITY),
                        "NEGATIVE_INFINITY" => Some(f64::NEG_INFINITY),
                        "NaN" => Some(f64::NAN),
                        "EPSILON" => Some(f64::EPSILON),
                        "MAX_SAFE_INTEGER" => Some(9007199254740991.0),
                        "MIN_SAFE_INTEGER" => Some(-9007199254740991.0),
                        _ => None,
                    };
                    if let Some(v) = c {
                        return Ok(IrExpr::new(IrType::Number, IrExprKind::Number(v)));
                    }
                }
                "process" if prop == "argv" => {
                    self.wasi_usage.args = true;
                    return Ok(IrExpr::new(
                        IrType::Array(Box::new(IrType::String)),
                        IrExprKind::ProcessArgs,
                    ));
                }
                other => {
                    // Enum member access: `Color.Red`
                    if let Some(ValueBinding::Enum(eid)) = self.lookup_value(other) {
                        let e = &self.enums[eid];
                        if let Some(&n) = e.num_members.get(prop) {
                            return Ok(IrExpr::new(
                                IrType::Enum(eid, EnumKind::Numeric),
                                IrExprKind::Number(n),
                            ));
                        }
                        if let Some(s) = e.str_members.get(prop) {
                            return Ok(IrExpr::new(
                                IrType::Enum(eid, EnumKind::String),
                                IrExprKind::String(s.clone()),
                            ));
                        }
                        return Err(self.err_type(
                            m.span.start,
                            format!("enum '{}' has no member '{prop}'", e.name),
                        ));
                    }
                    // Namespace member access: `utils.PI` or `utils.add`
                    if let Some(ValueBinding::Namespace(dep_id)) = self.lookup_value(other) {
                        if let Some(b) = self.lookup_module_export_value(dep_id, prop) {
                            return self.binding_to_expr(&b, m.span.start);
                        }
                        return Err(self.err_type(
                            m.span.start,
                            format!("namespace '{other}' has no export '{prop}'"),
                        ));
                    }
                    // Static class field: `Counter.total`
                    if let Some(ValueBinding::Class(cid)) = self.lookup_value(other) {
                        if let Some(&(gid, ref fty)) = self.classes[cid].static_fields.get(prop) {
                            return Ok(IrExpr::new(fty.clone(), IrExprKind::GlobalGet(gid)));
                        }
                    }
                }
            }
        }

        // process.env.FOO
        if let Expression::StaticMemberExpression(inner) = &m.object {
            if let Expression::Identifier(id) = &inner.object {
                if id.name == "process" && inner.property.name == "env" {
                    self.wasi_usage.env = true;
                    return Ok(IrExpr::new(
                        IrType::union(vec![IrType::String, IrType::Undefined]),
                        IrExprKind::ProcessEnvGet(Box::new(IrExpr::new(
                            IrType::String,
                            IrExprKind::String(prop.to_string()),
                        ))),
                    ));
                }
            }
        }

        let obj = self.lower_expr(&m.object, None)?;
        self.lower_field_access(obj, prop, m.span.start)
    }

    fn lower_field_access(
        &mut self,
        obj: IrExpr,
        prop: &str,
        offset: u32,
    ) -> CompilerResult<IrExpr> {
        if let Some(net_expr) = self.try_lower_net_field_access(&obj, prop) {
            return Ok(net_expr);
        }
        if prop == "length" {
            if obj.ty.is_string_like() {
                return Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::StringLen(Box::new(obj)),
                ));
            }
            if matches!(obj.ty, IrType::Array(_)) {
                return Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::ArrayLen(Box::new(obj)),
                ));
            }
            if let IrType::Tuple(ref els) = obj.ty {
                return Ok(IrExpr::new(
                    IrType::Number,
                    IrExprKind::Number(els.len() as f64),
                ));
            }
        }

        // Class getter
        if let IrType::Class(cid) = obj.ty {
            if let Some(&(gid_fn, ref rty)) = self.classes[cid].getters.get(prop) {
                return Ok(IrExpr::new(
                    rty.clone(),
                    IrExprKind::Call {
                        func: gid_fn,
                        args: vec![obj],
                    },
                ));
            }
        }

        // Tagged union common field access (e.g. `shape.kind`)
        if let IrType::Union(ref vs) = obj.ty {
            if let UnionRepr::TaggedBox(variants) = IrType::union_repr(vs) {
                let mut per_variant = Vec::new();
                let mut field_types = Vec::new();
                for (tag, v) in variants.iter().enumerate() {
                    if let Ok((foff, fty)) = self.resolve_field_offset(v, prop, offset) {
                        field_types.push(fty.clone());
                        per_variant.push((tag as u32, foff, fty));
                    }
                }
                if per_variant.len() == variants.len() && !per_variant.is_empty() {
                    let res_ty = IrType::union(field_types).widen();
                    return Ok(IrExpr::new(
                        res_ty,
                        IrExprKind::UnionFieldGet {
                            expr: Box::new(obj),
                            variants: per_variant,
                        },
                    ));
                }
            }
        }

        let (foff, fty) = self.resolve_field_offset(&obj.ty, prop, offset)?;
        Ok(IrExpr::new(
            fty,
            IrExprKind::FieldGet {
                object: Box::new(obj),
                offset: foff,
            },
        ))
    }

    fn resolve_field_offset(
        &self,
        ty: &IrType,
        prop: &str,
        offset: u32,
    ) -> CompilerResult<(u32, IrType)> {
        match ty {
            IrType::Object(o) => {
                let layout = o.layout();
                if let Some(fl) = layout.field(prop) {
                    Ok((fl.offset, fl.ty.clone()))
                } else {
                    Err(self.err_type(
                        offset,
                        format!("property '{prop}' does not exist on type '{}'", ty.display_name()),
                    ))
                }
            }
            IrType::Class(cid) => {
                if let Some(fl) = self.classes[*cid].fields.iter().find(|f| f.name == prop) {
                    Ok((fl.offset, fl.ty.clone()))
                } else {
                    Err(self.err_type(
                        offset,
                        format!(
                            "property '{prop}' does not exist on class '{}'",
                            self.classes[*cid].name
                        ),
                    ))
                }
            }
            other => Err(self.err_type(
                offset,
                format!(
                    "cannot access property '{prop}' on type '{}'",
                    other.display_name()
                ),
            )),
        }
    }

    fn lower_computed_member(
        &mut self,
        m: &'a ComputedMemberExpression<'a>,
    ) -> CompilerResult<IrExpr> {
        // process.env[key]
        if let Expression::StaticMemberExpression(inner) = &m.object {
            if let Expression::Identifier(id) = &inner.object {
                if id.name == "process" && inner.property.name == "env" {
                    self.wasi_usage.env = true;
                    let key = self.lower_expr(&m.expression, Some(&IrType::String))?;
                    return Ok(IrExpr::new(
                        IrType::union(vec![IrType::String, IrType::Undefined]),
                        IrExprKind::ProcessEnvGet(Box::new(key)),
                    ));
                }
            }
        }

        let obj = self.lower_expr(&m.object, None)?;
        if let Some(s) = eval_const_string(&m.expression) {
            return self.lower_field_access(obj, &s, m.span.start);
        }
        if let IrType::Tuple(ref els) = obj.ty {
            if let Some(n) = eval_const_number(&m.expression, &HashMap::new()) {
                return self.lower_index_const(obj, n as usize, m.span.start);
            }
            return Err(self.err_type(
                m.span.start,
                format!(
                    "tuple indexing requires a constant index (tuple has {} elements)",
                    els.len()
                ),
            ));
        }
        let idx = self.lower_expr(&m.expression, Some(&IrType::Number))?;
        match obj.ty.clone() {
            IrType::Array(elem_ty) => Ok(IrExpr::new(
                (*elem_ty).clone(),
                IrExprKind::ArrayGet {
                    array: Box::new(obj),
                    index: Box::new(idx),
                    elem_ty: *elem_ty,
                },
            )),
            IrType::String => Ok(IrExpr::new(
                IrType::String,
                IrExprKind::StringCharAt {
                    s: Box::new(obj),
                    index: Box::new(idx),
                },
            )),
            other => Err(self.err_type(
                m.span.start,
                format!("cannot index value of type '{}'", other.display_name()),
            )),
        }
    }

    fn lower_index_const(&self, obj: IrExpr, index: usize, offset: u32) -> CompilerResult<IrExpr> {
        match obj.ty.clone() {
            IrType::Tuple(els) => {
                let layout = IrType::tuple_layout(&els);
                let fl = layout.fields.get(index).ok_or_else(|| {
                    self.err_type(offset, format!("tuple index {index} out of bounds"))
                })?;
                Ok(IrExpr::new(
                    fl.ty.clone(),
                    IrExprKind::FieldGet {
                        object: Box::new(obj),
                        offset: fl.offset,
                    },
                ))
            }
            IrType::Array(elem_ty) => Ok(IrExpr::new(
                (*elem_ty).clone(),
                IrExprKind::ArrayGet {
                    array: Box::new(obj),
                    index: Box::new(IrExpr::new(
                        IrType::Number,
                        IrExprKind::Number(index as f64),
                    )),
                    elem_ty: *elem_ty,
                },
            )),
            other => Err(self.err_type(
                offset,
                format!("cannot destructure/index type '{}'", other.display_name()),
            )),
        }
    }

    fn lower_chain(&mut self, c: &'a ChainExpression<'a>) -> CompilerResult<IrExpr> {
        match &c.expression {
            ChainElement::StaticMemberExpression(m) => {
                let obj = self.lower_expr(&m.object, None)?;
                let prop = m.property.name.as_str();
                if let IrType::Union(ref vs) = obj.ty {
                    if let UnionRepr::NullablePtr(inner) = IrType::union_repr(vs) {
                        let tmp = self
                            .fn_stack
                            .last_mut()
                            .unwrap()
                            .alloc_local("__opt", obj.ty.clone());
                        let inner_ref = IrExpr::new((*inner).clone(), IrExprKind::LocalGet(tmp));
                        let access = self.lower_field_access(inner_ref, prop, m.span.start)?;
                        let res_ty = IrType::union(vec![access.ty.clone(), IrType::Undefined]);
                        let acc_c = self.coerce_expr(access, &res_ty, m.span.start)?;
                        let undef_c = self.default_expr_for_type(&res_ty);
                        return Ok(IrExpr::new(
                            res_ty.clone(),
                            IrExprKind::Sequence(vec![
                                IrExpr::new(
                                    obj.ty.clone(),
                                    IrExprKind::LocalSet(tmp, Box::new(obj)),
                                ),
                                IrExpr::new(
                                    res_ty,
                                    IrExprKind::Conditional {
                                        cond: Box::new(IrExpr::new(
                                            IrType::Boolean,
                                            IrExprKind::Binary {
                                                op: BinaryOp::Neq,
                                                left: Box::new(IrExpr::new(
                                                    IrType::Int32,
                                                    IrExprKind::LocalGet(tmp),
                                                )),
                                                right: Box::new(IrExpr::new(
                                                    IrType::Null,
                                                    IrExprKind::Null,
                                                )),
                                            },
                                        )),
                                        then_expr: Box::new(acc_c),
                                        else_expr: Box::new(undef_c),
                                    },
                                ),
                            ]),
                        ));
                    }
                }
                self.lower_field_access(obj, prop, m.span.start)
            }
            ChainElement::CallExpression(call) => self.lower_call(call),
            ChainElement::ComputedMemberExpression(m) => self.lower_computed_member(m),
            _ => Err(self.err_type(c.span.start, "unsupported optional chain")),
        }
    }

    // ========================================================================
    // Calls, Methods, Builtins & Generic Monomorphization
    // ========================================================================

    fn lower_call(&mut self, call: &'a CallExpression<'a>) -> CompilerResult<IrExpr> {
        // 1. `super(...)` constructor call inside subclass constructor
        if matches!(call.callee, Expression::Super(_)) {
            if let Some(cid) = self.fn_stack.last().and_then(|s| s.this_class) {
                if let Some(pid) = self.classes[cid].parent {
                    if let Some(pctor) = self.classes[pid].constructor {
                        let pparams = self.classes[pid].ctor_params.clone();
                        let mut args = vec![IrExpr::new(IrType::Class(pid), IrExprKind::LocalGet(0))];
                        for (i, arg) in call.arguments.iter().enumerate() {
                            if let Some(e) = arg.as_expression() {
                                let ctx = pparams.get(i).map(|p| p.ty.clone());
                                let lowered = self.lower_expr(e, ctx.as_ref())?;
                                let c = if let Some(ref ct) = ctx {
                                    self.coerce_expr(lowered, ct, e.span().start)?
                                } else {
                                    lowered
                                };
                                args.push(c);
                            }
                        }
                        return Ok(IrExpr::new(
                            IrType::Void,
                            IrExprKind::Call { func: pctor, args },
                        ));
                    }
                }
            }
            return Ok(IrExpr::new(IrType::Void, IrExprKind::Undefined));
        }

        // 2. Builtin global functions: parseFloat, parseInt, isNaN, isFinite, Number, String, Boolean
        if let Expression::Identifier(id) = &call.callee {
            match id.name.as_str() {
                "parseFloat" => {
                    let arg = self.lower_arg(call, 0, Some(&IrType::String))?;
                    return Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ParseFloat(Box::new(arg)),
                    ));
                }
                "parseInt" => {
                    let s = self.lower_arg(call, 0, Some(&IrType::String))?;
                    let r = if call.arguments.len() >= 2 {
                        Some(Box::new(self.lower_arg(call, 1, Some(&IrType::Number))?))
                    } else {
                        None
                    };
                    return Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ParseInt(Box::new(s), r),
                    ));
                }
                "isNaN" => {
                    let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    return Ok(IrExpr::new(IrType::Boolean, IrExprKind::IsNaN(Box::new(a))));
                }
                "isFinite" => {
                    let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    return Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::IsFinite(Box::new(a)),
                    ));
                }
                "Number" => {
                    let a = self.lower_arg(call, 0, None)?;
                    if a.ty.is_string_like() {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::ParseFloat(Box::new(a)),
                        ));
                    }
                    if a.ty.is_boolean_like() {
                        return Ok(IrExpr::new(
                            IrType::Number,
                            IrExprKind::CastNumber {
                                expr: Box::new(a),
                                target: IrType::Number,
                            },
                        ));
                    }
                    return Ok(a);
                }
                "String" => {
                    let a = self.lower_arg(call, 0, None)?;
                    return Ok(IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(a))));
                }
                "Boolean" => {
                    let a = self.lower_arg(call, 0, None)?;
                    return Ok(IrExpr::new(IrType::Boolean, IrExprKind::Truthy(Box::new(a))));
                }
                other => {
                    if let Some(net_expr) = self.try_lower_net_global_call(other, call)? {
                        return Ok(net_expr);
                    }
                }
            }
        }

        // 3. Static / Method Calls (`obj.method(...)`)
        if let Expression::StaticMemberExpression(mem) = &call.callee {
            let method = mem.property.name.as_str();
            if let Expression::Identifier(id) = &mem.object {
                match id.name.as_str() {
                    "console" => {
                        let is_stderr = matches!(method, "error" | "warn");
                        if is_stderr {
                            self.wasi_usage.stderr = true;
                        } else {
                            self.wasi_usage.stdout = true;
                        }
                        let mut args = Vec::new();
                        for a in &call.arguments {
                            if let Some(e) = a.as_expression() {
                                args.push(self.lower_expr(e, None)?);
                            }
                        }
                        return Ok(IrExpr::new(
                            IrType::Void,
                            IrExprKind::ConsoleLog { is_stderr, args },
                        ));
                    }
                    "Math" => return self.lower_math_call(method, call),
                    "Number" => match method {
                        "isNaN" => {
                            let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                            return Ok(IrExpr::new(IrType::Boolean, IrExprKind::IsNaN(Box::new(a))));
                        }
                        "isFinite" => {
                            let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                            return Ok(IrExpr::new(
                                IrType::Boolean,
                                IrExprKind::IsFinite(Box::new(a)),
                            ));
                        }
                        "isInteger" => {
                            let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                            return Ok(IrExpr::new(
                                IrType::Boolean,
                                IrExprKind::IsInteger(Box::new(a)),
                            ));
                        }
                        "parseFloat" => {
                            let a = self.lower_arg(call, 0, Some(&IrType::String))?;
                            return Ok(IrExpr::new(
                                IrType::Number,
                                IrExprKind::ParseFloat(Box::new(a)),
                            ));
                        }
                        "parseInt" => {
                            let s = self.lower_arg(call, 0, Some(&IrType::String))?;
                            let r = if call.arguments.len() >= 2 {
                                Some(Box::new(self.lower_arg(call, 1, Some(&IrType::Number))?))
                            } else {
                                None
                            };
                            return Ok(IrExpr::new(
                                IrType::Number,
                                IrExprKind::ParseInt(Box::new(s), r),
                            ));
                        }
                        _ => {}
                    },
                    "String" if method == "fromCharCode" => {
                        let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::StringFromCharCode(Box::new(a)),
                        ));
                    }
                    "JSON" if method == "stringify" => {
                        let a = self.lower_arg(call, 0, None)?;
                        return Ok(IrExpr::new(
                            IrType::String,
                            IrExprKind::JsonStringify(Box::new(a)),
                        ));
                    }
                    "JSON" | "Response" => {
                        if let Some(net_expr) =
                            self.try_lower_net_static_call(id.name.as_str(), method, call)?
                        {
                            return Ok(net_expr);
                        }
                    }
                    "Array" if method == "isArray" => {
                        let a = self.lower_arg(call, 0, None)?;
                        let is_arr = matches!(a.ty, IrType::Array(_));
                        return Ok(IrExpr::new(IrType::Boolean, IrExprKind::Bool(is_arr)));
                    }
                    "process" if method == "exit" => {
                        self.wasi_usage.exit = true;
                        let code = if call.arguments.is_empty() {
                            IrExpr::new(IrType::Number, IrExprKind::Number(0.0))
                        } else {
                            self.lower_arg(call, 0, Some(&IrType::Number))?
                        };
                        return Ok(IrExpr::new(
                            IrType::Never,
                            IrExprKind::ProcessExit(Box::new(code)),
                        ));
                    }
                    other => {
                        // Namespace call `ns.fn(...)`
                        if let Some(ValueBinding::Namespace(dep_id)) = self.lookup_value(other) {
                            if let Some(b) = self.lookup_module_export_value(dep_id, method) {
                                return self.lower_call_binding(&b, call);
                            }
                            return Err(self.err_type(
                                call.span.start,
                                format!("namespace '{other}' has no exported function '{method}'"),
                            ));
                        }
                        // Static class method call `ClassName.create(...)`
                        if let Some(ValueBinding::Class(cid)) = self.lookup_value(other) {
                            if let Some((fid, sig)) =
                                self.classes[cid].static_methods.get(method).cloned()
                            {
                                return self.lower_direct_call(fid, &sig, call, None);
                            }
                        }
                    }
                }
            }

            // Instance method call on value (class method, string method, array method, number method, object fn field)
            let obj = self.lower_expr(&mem.object, None)?;
            return self.lower_method_call(obj, method, call);
        }

        // 4. Direct identifier call (`foo(...)`, including generic `foo<T>(...)`)
        if let Expression::Identifier(id) = &call.callee {
            let name = id.name.as_str();
            if let Some(binding) = self.lookup_value_with_capture(name) {
                return self.lower_call_binding(&binding, call);
            }
            return Err(self.err_type(id.span.start, format!("undefined function '{name}'")));
        }

        // 5. General closure/callable expression (`getFn()(1, 2)`)
        let callee = self.lower_expr(&call.callee, None)?;
        let IrType::Function(sig) = callee.ty.clone() else {
            return Err(self.err_type(
                call.span.start,
                format!("type '{}' is not callable", callee.ty.display_name()),
            ));
        };
        let args = self.lower_call_args(&sig, call)?;
        Ok(IrExpr::new(
            (*sig.ret).clone(),
            IrExprKind::CallClosure {
                callee: Box::new(callee),
                args,
                sig,
            },
        ))
    }

    fn lower_call_binding(
        &mut self,
        binding: &ValueBinding,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<IrExpr> {
        match binding {
            ValueBinding::Function(fid, sig) => self.lower_direct_call(*fid, sig, call, None),
            ValueBinding::GenericFunction(orig_mod, fname) => {
                let (fid, sig) = self.instantiate_generic_fn(*orig_mod, fname, call)?;
                self.lower_direct_call(fid, &sig, call, None)
            }
            _ => {
                let callee = self.binding_to_expr(binding, call.span.start)?;
                let IrType::Function(sig) = callee.ty.clone() else {
                    return Err(self.err_type(
                        call.span.start,
                        format!("type '{}' is not callable", callee.ty.display_name()),
                    ));
                };
                let args = self.lower_call_args(&sig, call)?;
                Ok(IrExpr::new(
                    (*sig.ret).clone(),
                    IrExprKind::CallClosure {
                        callee: Box::new(callee),
                        args,
                        sig,
                    },
                ))
            }
        }
    }

    fn lower_direct_call(
        &mut self,
        fid: FuncId,
        sig: &FnSig,
        call: &'a CallExpression<'a>,
        this_arg: Option<IrExpr>,
    ) -> CompilerResult<IrExpr> {
        let mut args = Vec::new();
        if let Some(t) = this_arg {
            args.push(t);
        }
        args.extend(self.lower_call_args(sig, call)?);
        let ret = self.functions[fid].ret.clone();
        Ok(IrExpr::new(ret, IrExprKind::Call { func: fid, args }))
    }

    fn lower_call_args(
        &mut self,
        sig: &FnSig,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<Vec<IrExpr>> {
        let mut args = Vec::with_capacity(sig.params.len());
        for (i, param) in sig.params.iter().enumerate() {
            if let Some(arg) = call.arguments.get(i).and_then(|a| a.as_expression()) {
                let lowered = self.lower_expr(arg, Some(&param.ty))?;
                let coerced = self.coerce_expr(lowered, &param.ty, arg.span().start)?;
                args.push(coerced);
            } else if param.optional {
                args.push(self.default_expr_for_type(&param.ty));
            } else {
                return Err(self.err_type(
                    call.span.start,
                    format!(
                        "missing required argument '{}' (expected {} args, got {})",
                        param.name,
                        sig.params.len(),
                        call.arguments.len()
                    ),
                ));
            }
        }
        Ok(args)
    }

    fn lower_arg(
        &mut self,
        call: &'a CallExpression<'a>,
        idx: usize,
        ctx: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        let arg = call
            .arguments
            .get(idx)
            .and_then(|a| a.as_expression())
            .ok_or_else(|| {
                self.err_type(call.span.start, format!("missing argument at index {idx}"))
            })?;
        self.lower_expr(arg, ctx)
    }

    fn instantiate_generic_fn(
        &mut self,
        orig_mod: ModuleId,
        fname: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<(FuncId, FnSig)> {
        let f_ast = *self.mod_tables[orig_mod]
            .fn_asts
            .get(fname)
            .ok_or_else(|| self.err_type(call.span.start, format!("generic function '{fname}' not found")))?;
        let tp_decls = f_ast.type_parameters.as_deref().unwrap();

        // Explicit type arguments OR automatic inference from call arguments!
        let mut type_args: Vec<IrType> = Vec::new();
        if let Some(explicit) = &call.type_arguments {
            for t in &explicit.params {
                type_args.push(self.resolve_ts_type(t)?);
            }
        } else {
            // Infer type arguments from call argument expressions
            let mut inferred: BTreeMap<String, IrType> = BTreeMap::new();
            let prev_tp = self.type_params.clone();
            for p in &tp_decls.params {
                let n = p.name.name.to_string();
                self.type_params.insert(n.clone(), IrType::TypeParam(n));
            }
            for (i, param) in f_ast.params.items.iter().enumerate() {
                if let (Some(ta), Some(arg_e)) = (
                    &param.type_annotation,
                    call.arguments.get(i).and_then(|a| a.as_expression()),
                ) {
                    let param_pattern = self.resolve_type_in_module(orig_mod, &ta.type_annotation)?;
                    let arg_val = self.lower_expr(arg_e, None)?;
                    unify_type_params(&param_pattern, &arg_val.ty.widen(), &mut inferred);
                }
            }
            self.type_params = prev_tp;
            for p in &tp_decls.params {
                let n = p.name.name.to_string();
                if let Some(t) = inferred.get(&n) {
                    type_args.push(t.clone());
                } else if let Some(def) = &p.default {
                    type_args.push(self.resolve_type_in_module(orig_mod, def)?);
                } else {
                    return Err(self.err_type(
                        call.span.start,
                        format!("could not infer generic type parameter '{n}' for '{fname}'"),
                    ));
                }
            }
        }

        let cache_key = (
            orig_mod,
            fname.to_string(),
            type_args
                .iter()
                .map(|t| t.display_name())
                .collect::<Vec<_>>()
                .join(","),
        );
        if let Some(hit) = self.mono_cache.get(&cache_key) {
            return Ok(hit.clone());
        }

        // Bind type parameters and lower the specialized function!
        let prev_tp = self.type_params.clone();
        let prev_m = self.cur_module;
        self.cur_module = orig_mod;
        for (i, p) in tp_decls.params.iter().enumerate() {
            if let Some(arg) = type_args.get(i) {
                self.type_params.insert(p.name.name.to_string(), arg.clone());
            }
        }
        let sig = self.resolve_fn_signature(f_ast)?;
        let fid = self.functions.len();
        self.functions.push(IrFunction {
            id: fid,
            name: format!("{fname}<{}>", cache_key.2),
            params: sig
                .params
                .iter()
                .map(|p| (p.name.clone(), p.ty.clone()))
                .collect(),
            ret: (*sig.ret).clone(),
            locals: Vec::new(),
            body: Vec::new(),
            is_closure: false,
            env_layout: None,
        });
        self.mono_cache.insert(cache_key.clone(), (fid, sig.clone()));

        self.lower_function_body(orig_mod, fid, &sig, f_ast, None)?;
        let final_sig = FnSig {
            params: sig.params,
            ret: Box::new(self.functions[fid].ret.clone()),
        };
        self.mono_cache.insert(cache_key, (fid, final_sig.clone()));

        self.cur_module = prev_m;
        self.type_params = prev_tp;
        Ok((fid, final_sig))
    }

    fn lower_math_call(
        &mut self,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<IrExpr> {
        let unary = match method {
            "abs" => Some(MathUnaryOp::Abs),
            "sqrt" => Some(MathUnaryOp::Sqrt),
            "floor" => Some(MathUnaryOp::Floor),
            "ceil" => Some(MathUnaryOp::Ceil),
            "trunc" => Some(MathUnaryOp::Trunc),
            "round" => Some(MathUnaryOp::Round),
            "sign" => Some(MathUnaryOp::Sign),
            "sin" => Some(MathUnaryOp::Sin),
            "cos" => Some(MathUnaryOp::Cos),
            "tan" => Some(MathUnaryOp::Tan),
            "exp" => Some(MathUnaryOp::Exp),
            "log" => Some(MathUnaryOp::Log),
            "clz32" => Some(MathUnaryOp::Clz32),
            _ => None,
        };
        if let Some(op) = unary {
            let a = self.lower_arg(call, 0, Some(&IrType::Number))?;
            return Ok(IrExpr::new(
                IrType::Number,
                IrExprKind::MathUnary(op, Box::new(a)),
            ));
        }
        let binary = match method {
            "min" => Some(MathBinaryOp::Min),
            "max" => Some(MathBinaryOp::Max),
            "pow" => Some(MathBinaryOp::Pow),
            "imul" => Some(MathBinaryOp::Imul),
            "hypot" => Some(MathBinaryOp::Hypot),
            _ => None,
        };
        if let Some(op) = binary {
            let mut acc = self.lower_arg(call, 0, Some(&IrType::Number))?;
            for i in 1..call.arguments.len() {
                let next = self.lower_arg(call, i, Some(&IrType::Number))?;
                acc = IrExpr::new(
                    IrType::Number,
                    IrExprKind::MathBinary(op, Box::new(acc), Box::new(next)),
                );
            }
            return Ok(acc);
        }
        Err(self.err_type(call.span.start, format!("unsupported Math.{method}")))
    }

    fn lower_method_call(
        &mut self,
        obj: IrExpr,
        method: &str,
        call: &'a CallExpression<'a>,
    ) -> CompilerResult<IrExpr> {
        if let Some(net_expr) = self.try_lower_net_method_call(&obj, method, call)? {
            return Ok(net_expr);
        }
        // Class method call
        if let IrType::Class(cid) = obj.ty {
            if let Some((fid, sig)) = self.classes[cid].methods.get(method).cloned() {
                return self.lower_direct_call(fid, &sig, call, Some(obj));
            }
        }

        // String methods
        if obj.ty.is_string_like() {
            return match method {
                "slice" | "substring" => {
                    let start = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    let end = if call.arguments.len() >= 2 {
                        Some(Box::new(self.lower_arg(call, 1, Some(&IrType::Number))?))
                    } else {
                        None
                    };
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringSlice {
                            s: Box::new(obj),
                            start: Box::new(start),
                            end,
                        },
                    ))
                }
                "indexOf" => {
                    let ndl = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::StringIndexOf {
                            s: Box::new(obj),
                            needle: Box::new(ndl),
                        },
                    ))
                }
                "includes" => {
                    let ndl = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Ge,
                            left: Box::new(IrExpr::new(
                                IrType::Number,
                                IrExprKind::StringIndexOf {
                                    s: Box::new(obj),
                                    needle: Box::new(ndl),
                                },
                            )),
                            right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(0.0))),
                        },
                    ))
                }
                "startsWith" => {
                    let ndl = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::StringStartsEndsWith {
                            s: Box::new(obj),
                            needle: Box::new(ndl),
                            is_ends: false,
                        },
                    ))
                }
                "endsWith" => {
                    let ndl = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::StringStartsEndsWith {
                            s: Box::new(obj),
                            needle: Box::new(ndl),
                            is_ends: true,
                        },
                    ))
                }
                "trim" => Ok(IrExpr::new(
                    IrType::String,
                    IrExprKind::StringTransform {
                        s: Box::new(obj),
                        op: StringTransformOp::Trim,
                    },
                )),
                "toUpperCase" => Ok(IrExpr::new(
                    IrType::String,
                    IrExprKind::StringTransform {
                        s: Box::new(obj),
                        op: StringTransformOp::ToUpper,
                    },
                )),
                "toLowerCase" => Ok(IrExpr::new(
                    IrType::String,
                    IrExprKind::StringTransform {
                        s: Box::new(obj),
                        op: StringTransformOp::ToLower,
                    },
                )),
                "charCodeAt" => {
                    let idx = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::StringCharCodeAt {
                            s: Box::new(obj),
                            index: Box::new(idx),
                        },
                    ))
                }
                "charAt" => {
                    let idx = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringCharAt {
                            s: Box::new(obj),
                            index: Box::new(idx),
                        },
                    ))
                }
                "repeat" => {
                    let cnt = self.lower_arg(call, 0, Some(&IrType::Number))?;
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringRepeat {
                            s: Box::new(obj),
                            count: Box::new(cnt),
                        },
                    ))
                }
                "replace" | "replaceAll" => {
                    let from = self.lower_arg(call, 0, Some(&IrType::String))?;
                    let to = self.lower_arg(call, 1, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringReplace {
                            s: Box::new(obj),
                            from: Box::new(from),
                            to: Box::new(to),
                            all: method == "replaceAll",
                        },
                    ))
                }
                "split" => {
                    let sep = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::Array(Box::new(IrType::String)),
                        IrExprKind::StringSplit {
                            s: Box::new(obj),
                            sep: Box::new(sep),
                        },
                    ))
                }
                "concat" => {
                    let other = self.lower_arg(call, 0, Some(&IrType::String))?;
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::StringConcat(Box::new(obj), Box::new(other)),
                    ))
                }
                "toString" => Ok(obj),
                _ => Err(self.err_type(call.span.start, format!("unsupported string.{method}()"))),
            };
        }

        // Number methods
        if obj.ty.is_number_like() {
            return match method {
                "toString" => Ok(IrExpr::new(IrType::String, IrExprKind::ToString(Box::new(obj)))),
                "toFixed" => {
                    let digits = if call.arguments.is_empty() {
                        IrExpr::new(IrType::Number, IrExprKind::Number(0.0))
                    } else {
                        self.lower_arg(call, 0, Some(&IrType::Number))?
                    };
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::NumberToFixed(Box::new(obj), Box::new(digits)),
                    ))
                }
                _ => Err(self.err_type(call.span.start, format!("unsupported number.{method}()"))),
            };
        }

        // Array methods
        if let IrType::Array(elem_ty) = obj.ty.clone() {
            return match method {
                "push" => {
                    let val = self.lower_arg(call, 0, Some(&elem_ty))?;
                    let val_c = self.coerce_expr(val, &elem_ty, call.span.start)?;
                    Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ArrayPush {
                            array: Box::new(obj),
                            value: Box::new(val_c),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "pop" => Ok(IrExpr::new(
                    (*elem_ty).clone(),
                    IrExprKind::ArrayPop {
                        array: Box::new(obj),
                        elem_ty: *elem_ty,
                    },
                )),
                "slice" => {
                    let start = if call.arguments.is_empty() {
                        IrExpr::new(IrType::Number, IrExprKind::Number(0.0))
                    } else {
                        self.lower_arg(call, 0, Some(&IrType::Number))?
                    };
                    let end = if call.arguments.len() >= 2 {
                        Some(Box::new(self.lower_arg(call, 1, Some(&IrType::Number))?))
                    } else {
                        None
                    };
                    Ok(IrExpr::new(
                        IrType::Array(elem_ty.clone()),
                        IrExprKind::ArraySlice {
                            array: Box::new(obj),
                            start: Box::new(start),
                            end,
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "join" => {
                    let sep = if call.arguments.is_empty() {
                        IrExpr::new(IrType::String, IrExprKind::String(",".to_string()))
                    } else {
                        self.lower_arg(call, 0, Some(&IrType::String))?
                    };
                    Ok(IrExpr::new(
                        IrType::String,
                        IrExprKind::ArrayJoin {
                            array: Box::new(obj),
                            sep: Box::new(sep),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "indexOf" => {
                    let ndl = self.lower_arg(call, 0, Some(&elem_ty))?;
                    Ok(IrExpr::new(
                        IrType::Number,
                        IrExprKind::ArrayIndexOf {
                            array: Box::new(obj),
                            needle: Box::new(ndl),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "includes" => {
                    let ndl = self.lower_arg(call, 0, Some(&elem_ty))?;
                    Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::Binary {
                            op: BinaryOp::Ge,
                            left: Box::new(IrExpr::new(
                                IrType::Number,
                                IrExprKind::ArrayIndexOf {
                                    array: Box::new(obj),
                                    needle: Box::new(ndl),
                                    elem_ty: *elem_ty,
                                },
                            )),
                            right: Box::new(IrExpr::new(IrType::Number, IrExprKind::Number(0.0))),
                        },
                    ))
                }
                "reverse" => Ok(IrExpr::new(
                    IrType::Array(elem_ty.clone()),
                    IrExprKind::ArrayReverse {
                        array: Box::new(obj),
                        elem_ty: *elem_ty,
                    },
                )),
                "concat" => {
                    let other = self.lower_arg(call, 0, Some(&IrType::Array(elem_ty.clone())))?;
                    Ok(IrExpr::new(
                        IrType::Array(elem_ty.clone()),
                        IrExprKind::ArrayConcat {
                            left: Box::new(obj),
                            right: Box::new(other),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "map" => {
                    let cb_ctx = IrType::Function(FnSig {
                        params: vec![
                            FnParam {
                                name: "item".into(),
                                ty: (*elem_ty).clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "index".into(),
                                ty: IrType::Number,
                                optional: true,
                            },
                        ],
                        ret: Box::new(IrType::Void),
                    });
                    let cb = self.lower_arg(call, 0, Some(&cb_ctx))?;
                    let dst_elem = if let IrType::Function(ref sig) = cb.ty {
                        (*sig.ret).clone()
                    } else {
                        (*elem_ty).clone()
                    };
                    Ok(IrExpr::new(
                        IrType::Array(Box::new(dst_elem.clone())),
                        IrExprKind::ArrayMap {
                            array: Box::new(obj),
                            callback: Box::new(cb),
                            src_elem: *elem_ty,
                            dst_elem,
                        },
                    ))
                }
                "filter" => {
                    let cb_ctx = IrType::Function(FnSig {
                        params: vec![
                            FnParam {
                                name: "item".into(),
                                ty: (*elem_ty).clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "index".into(),
                                ty: IrType::Number,
                                optional: true,
                            },
                        ],
                        ret: Box::new(IrType::Boolean),
                    });
                    let cb = self.lower_arg(call, 0, Some(&cb_ctx))?;
                    Ok(IrExpr::new(
                        IrType::Array(elem_ty.clone()),
                        IrExprKind::ArrayFilter {
                            array: Box::new(obj),
                            callback: Box::new(cb),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "reduce" => {
                    let init = self.lower_arg(call, 1, None)?;
                    let acc_ty = init.ty.widen();
                    let cb_ctx = IrType::Function(FnSig {
                        params: vec![
                            FnParam {
                                name: "acc".into(),
                                ty: acc_ty.clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "item".into(),
                                ty: (*elem_ty).clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "index".into(),
                                ty: IrType::Number,
                                optional: true,
                            },
                        ],
                        ret: Box::new(acc_ty.clone()),
                    });
                    let cb = self.lower_arg(call, 0, Some(&cb_ctx))?;
                    Ok(IrExpr::new(
                        acc_ty.clone(),
                        IrExprKind::ArrayReduce {
                            array: Box::new(obj),
                            callback: Box::new(cb),
                            init: Box::new(init),
                            elem_ty: *elem_ty,
                            acc_ty,
                        },
                    ))
                }
                "forEach" => {
                    let cb_ctx = IrType::Function(FnSig {
                        params: vec![
                            FnParam {
                                name: "item".into(),
                                ty: (*elem_ty).clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "index".into(),
                                ty: IrType::Number,
                                optional: true,
                            },
                        ],
                        ret: Box::new(IrType::Void),
                    });
                    let cb = self.lower_arg(call, 0, Some(&cb_ctx))?;
                    Ok(IrExpr::new(
                        IrType::Void,
                        IrExprKind::ArrayForEach {
                            array: Box::new(obj),
                            callback: Box::new(cb),
                            elem_ty: *elem_ty,
                        },
                    ))
                }
                "some" | "every" => {
                    let cb_ctx = IrType::Function(FnSig {
                        params: vec![
                            FnParam {
                                name: "item".into(),
                                ty: (*elem_ty).clone(),
                                optional: false,
                            },
                            FnParam {
                                name: "index".into(),
                                ty: IrType::Number,
                                optional: true,
                            },
                        ],
                        ret: Box::new(IrType::Boolean),
                    });
                    let cb = self.lower_arg(call, 0, Some(&cb_ctx))?;
                    Ok(IrExpr::new(
                        IrType::Boolean,
                        IrExprKind::ArraySomeEvery {
                            array: Box::new(obj),
                            callback: Box::new(cb),
                            elem_ty: *elem_ty,
                            is_every: method == "every",
                        },
                    ))
                }
                _ => Err(self.err_type(call.span.start, format!("unsupported array.{method}()"))),
            };
        }

        // Object function field call (`obj.fn(args)`)
        if let Ok(callee) = self.lower_field_access(obj, method, call.span.start) {
            if let IrType::Function(sig) = callee.ty.clone() {
                let args = self.lower_call_args(&sig, call)?;
                return Ok(IrExpr::new(
                    (*sig.ret).clone(),
                    IrExprKind::CallClosure {
                        callee: Box::new(callee),
                        args,
                        sig,
                    },
                ));
            }
        }

        Err(self.err_type(call.span.start, format!("method '{method}' not found")))
    }

    fn lower_new(&mut self, n: &'a NewExpression<'a>) -> CompilerResult<IrExpr> {
        if let Expression::Identifier(id) = &n.callee {
            let name = id.name.as_str();
            if let Some(net_expr) = self.try_lower_net_new(name, n)? {
                return Ok(net_expr);
            }
            if name == "Error" {
                let msg = n
                    .arguments
                    .first()
                    .and_then(|a| a.as_expression())
                    .map(|e| self.lower_expr(e, Some(&IrType::String)))
                    .transpose()?
                    .unwrap_or_else(|| IrExpr::new(IrType::String, IrExprKind::String("Error".into())));
                return Ok(msg);
            }
            if let Some(ValueBinding::Class(cid)) = self.lookup_value(name) {
                let ctor_params = self.classes[cid].ctor_params.clone();
                let mut args = Vec::new();
                for (i, p) in ctor_params.iter().enumerate() {
                    if let Some(a) = n.arguments.get(i).and_then(|x| x.as_expression()) {
                        let lowered = self.lower_expr(a, Some(&p.ty))?;
                        args.push(self.coerce_expr(lowered, &p.ty, a.span().start)?);
                    } else if p.optional {
                        args.push(self.default_expr_for_type(&p.ty));
                    } else {
                        return Err(self.err_type(
                            n.span.start,
                            format!("missing constructor argument '{}'", p.name),
                        ));
                    }
                }
                return Ok(IrExpr::new(
                    IrType::Class(cid),
                    IrExprKind::NewClass { class_id: cid, args },
                ));
            }
        }
        Err(self.err_type(n.span.start, "unsupported 'new' expression"))
    }

    fn lower_arrow(
        &mut self,
        af: &'a ArrowFunctionExpression<'a>,
        contextual: Option<&IrType>,
    ) -> CompilerResult<IrExpr> {
        match &af.body {
            ArrowFunctionBody::FunctionBody(body) => self.lower_nested_closure(
                &af.params,
                af.return_type.as_deref(),
                Some(body),
                None,
                contextual,
                af.span.start,
            ),
            other => self.lower_nested_closure(
                &af.params,
                af.return_type.as_deref(),
                None,
                other.as_expression(),
                contextual,
                af.span.start,
            ),
        }
    }

    fn lower_nested_closure(
        &mut self,
        params: &'a FormalParameters<'a>,
        ret_annot: Option<&'a TSTypeAnnotation<'a>>,
        body_block: Option<&'a FunctionBody<'a>>,
        body_expr: Option<&'a Expression<'a>>,
        contextual: Option<&IrType>,
        offset: u32,
    ) -> CompilerResult<IrExpr> {
        let ctx_sig = match contextual {
            Some(IrType::Function(s)) => Some(s),
            _ => None,
        };
        let mut fn_params = Vec::new();
        for (i, p) in params.items.iter().enumerate() {
            let pname = pattern_ident_name(&p.pattern).unwrap_or_else(|| format!("p{i}"));
            let ctx_p = ctx_sig.and_then(|s| s.params.get(i)).map(|cp| &cp.ty);
            let pty = self.resolve_param_type(p, ctx_p)?;
            fn_params.push(FnParam {
                name: pname,
                ty: pty,
                optional: p.optional || p.initializer.is_some(),
            });
        }
        let explicit_ret = match ret_annot {
            Some(rt) => Some(self.resolve_ts_type(&rt.type_annotation)?),
            None => ctx_sig
                .map(|s| (*s.ret).clone())
                .filter(|t| !matches!(t, IrType::Void)),
        };

        let fid = self.functions.len();
        let mut wasm_params = vec![("__env".to_string(), IrType::Int32)];
        for p in &fn_params {
            wasm_params.push((p.name.clone(), p.ty.clone()));
        }
        self.functions.push(IrFunction {
            id: fid,
            name: format!("__closure_{fid}"),
            params: wasm_params,
            ret: explicit_ret.clone().unwrap_or(IrType::Void),
            locals: Vec::new(),
            body: Vec::new(),
            is_closure: true,
            env_layout: None,
        });

        let mut scope = FnScope::new(1 + fn_params.len() as u32, explicit_ret.clone(), None);
        scope.env_local = Some(0);
        for (i, p) in fn_params.iter().enumerate() {
            scope.define(p.name.clone(), ValueBinding::Local(1 + i as u32, p.ty.clone()));
        }
        self.fn_stack.push(scope);

        let mut body_stmts = Vec::new();
        let mut inferred_ret = explicit_ret.clone().unwrap_or(IrType::Void);
        if let Some(expr) = body_expr {
            let lowered = self.lower_expr(expr, explicit_ret.as_ref())?;
            let coerced = if let Some(ref er) = explicit_ret {
                self.coerce_expr(lowered, er, offset)?
            } else {
                inferred_ret = lowered.ty.widen();
                lowered
            };
            if inferred_ret.wasm_val_type().is_some() {
                body_stmts.push(IrStmt::Return(Some(coerced)));
            } else {
                body_stmts.push(IrStmt::Expr(coerced));
            }
        } else if let Some(blk) = body_block {
            for s in &blk.statements {
                body_stmts.extend(self.lower_stmt(s)?);
            }
        }

        let finished = self.fn_stack.pop().unwrap();
        if explicit_ret.is_none() && !finished.inferred_rets.is_empty() {
            inferred_ret = IrType::union(finished.inferred_rets).widen();
        }

        // Materialize captured variables from enclosing scope!
        let mut capture_inits = Vec::new();
        let mut env_size = 0u32;
        for (cname, cty, parent_binding) in &finished.captures {
            let &(off, _) = finished.capture_map.get(cname).unwrap();
            let (sz, _) = cty.mem_size_align();
            env_size = env_size.max(off + sz);
            let val_expr = self.binding_to_expr(parent_binding, offset)?;
            capture_inits.push((off, cty.clone(), val_expr));
        }
        env_size = if env_size > 0 {
            align_up(env_size, 8)
        } else {
            0
        };

        self.functions[fid].locals = finished.locals;
        self.functions[fid].body = body_stmts;
        self.functions[fid].ret = inferred_ret.clone();

        let sig = FnSig {
            params: fn_params,
            ret: Box::new(inferred_ret),
        };
        Ok(IrExpr::new(
            IrType::Function(sig),
            IrExprKind::MakeClosure {
                func: fid,
                captures: capture_inits,
                env_size,
            },
        ))
    }

    // ========================================================================
    // Coercion & Default Values
    // ========================================================================

    fn coerce_expr(
        &self,
        expr: IrExpr,
        target: &IrType,
        offset: u32,
    ) -> CompilerResult<IrExpr> {
        if expr.ty == *target || matches!(expr.ty, IrType::Never) || matches!(target, IrType::Void)
        {
            return Ok(expr);
        }
        if !expr.ty.is_assignable_to(target, &|a, b| self.is_subclass(a, b)) {
            return Err(self.err_type(
                offset,
                format!(
                    "type '{}' is not assignable to type '{}'",
                    expr.ty.display_name(),
                    target.display_name()
                ),
            ));
        }

        // Literal -> Primitive or Enum -> Primitive (same Wasm representation)
        if expr.ty.widen() == target.widen()
            && !matches!(expr.ty, IrType::Object(_) | IrType::Union(_))
            && !matches!(target, IrType::Object(_) | IrType::Union(_))
        {
            return Ok(IrExpr::new(target.clone(), expr.kind));
        }

        // Structural object coercion (when field layouts differ!)
        if let (IrType::Object(src_o), IrType::Object(dst_o)) = (&expr.ty, target) {
            let sl = src_o.layout();
            let dl = dst_o.layout();
            if sl == dl {
                return Ok(IrExpr::new(target.clone(), expr.kind));
            }
            return Ok(IrExpr::new(
                target.clone(),
                IrExprKind::CoerceObject {
                    expr: Box::new(expr),
                    src_layout: sl,
                    dst_layout: dl,
                },
            ));
        }

        // Value -> Union coercion
        if let IrType::Union(vs) = target {
            if !matches!(expr.ty, IrType::Union(_)) {
                match IrType::union_repr(vs) {
                    UnionRepr::UnboxedNumber
                    | UnionRepr::UnboxedString
                    | UnionRepr::UnboxedBoolean => {
                        return Ok(IrExpr::new(target.clone(), expr.kind));
                    }
                    UnionRepr::NullablePtr(inner) => {
                        if expr.ty.is_nullish() {
                            return Ok(IrExpr::new(target.clone(), IrExprKind::Null));
                        }
                        let c = self.coerce_expr(expr, &inner, offset)?;
                        return Ok(IrExpr::new(target.clone(), c.kind));
                    }
                    UnionRepr::TaggedBox(variants) => {
                        let tag = variants
                            .iter()
                            .position(|v| {
                                expr.ty.is_assignable_to(v, &|a, b| self.is_subclass(a, b))
                            })
                            .unwrap_or(0);
                        let variant_ty = &variants[tag];
                        let coerced_inner = self.coerce_expr(expr, variant_ty, offset)?;
                        return Ok(IrExpr::new(
                            target.clone(),
                            IrExprKind::UnionBox {
                                expr: Box::new(coerced_inner),
                                tag: tag as u32,
                            },
                        ));
                    }
                }
            }
        }

        Ok(IrExpr::new(target.clone(), expr.kind))
    }

    fn default_expr_for_type(&self, ty: &IrType) -> IrExpr {
        match ty {
            IrType::Number | IrType::Literal(LiteralType::Number(_)) => {
                IrExpr::new(ty.clone(), IrExprKind::Number(0.0))
            }
            IrType::Boolean | IrType::Literal(LiteralType::Boolean(_)) => {
                IrExpr::new(ty.clone(), IrExprKind::Bool(false))
            }
            IrType::BigInt => IrExpr::new(ty.clone(), IrExprKind::BigInt(0)),
            IrType::Int32 => IrExpr::new(ty.clone(), IrExprKind::Int32(0)),
            IrType::String | IrType::Literal(LiteralType::String(_)) => {
                IrExpr::new(ty.clone(), IrExprKind::String(String::new()))
            }
            IrType::Null => IrExpr::new(IrType::Null, IrExprKind::Null),
            IrType::Union(vs) => match IrType::union_repr(vs) {
                UnionRepr::TaggedBox(variants) => {
                    if let Some(tag) = variants.iter().position(|v| v.is_nullish()) {
                        IrExpr::new(
                            ty.clone(),
                            IrExprKind::UnionBox {
                                expr: Box::new(IrExpr::new(IrType::Null, IrExprKind::Null)),
                                tag: tag as u32,
                            },
                        )
                    } else {
                        IrExpr::new(ty.clone(), IrExprKind::Null)
                    }
                }
                _ => IrExpr::new(ty.clone(), IrExprKind::Null),
            },
            _ => IrExpr::new(ty.clone(), IrExprKind::Undefined),
        }
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

fn binding_type(b: &ValueBinding) -> IrType {
    match b {
        ValueBinding::Local(_, t)
        | ValueBinding::Global(_, t)
        | ValueBinding::Capture { ty: t, .. } => t.clone(),
        ValueBinding::Function(_, sig) => IrType::Function(sig.clone()),
        ValueBinding::Class(cid) => IrType::Class(*cid),
        ValueBinding::Enum(eid) => IrType::Enum(*eid, EnumKind::Numeric),
        _ => IrType::Void,
    }
}

fn find_discriminated_variant(variants: &[IrType], field: &str, lit_val: &str) -> Option<IrType> {
    for v in variants {
        if let IrType::Object(o) = v {
            if let Some(f) = o.get(field) {
                if matches!(&f.ty, IrType::Literal(LiteralType::String(s)) if s == lit_val) {
                    return Some(v.clone());
                }
            }
        }
    }
    None
}

fn unify_type_params(pattern: &IrType, actual: &IrType, out: &mut BTreeMap<String, IrType>) {
    match (pattern, actual) {
        (IrType::TypeParam(name), concrete) => {
            out.entry(name.clone()).or_insert_with(|| concrete.clone());
        }
        (IrType::Array(pa), IrType::Array(aa)) => unify_type_params(pa, aa, out),
        (IrType::Tuple(ps), IrType::Tuple(as_)) => {
            for (p, a) in ps.iter().zip(as_.iter()) {
                unify_type_params(p, a, out);
            }
        }
        (IrType::Object(po), IrType::Object(ao)) => {
            for (k, pf) in &po.fields {
                if let Some(af) = ao.fields.get(k) {
                    unify_type_params(&pf.ty, &af.ty, out);
                }
            }
        }
        (IrType::Function(ps), IrType::Function(as_)) => {
            for (pp, ap) in ps.params.iter().zip(as_.params.iter()) {
                unify_type_params(&pp.ty, &ap.ty, out);
            }
            unify_type_params(&ps.ret, &as_.ret, out);
        }
        _ => {}
    }
}

fn extract_string_literal_keys(ty: &IrType) -> Vec<String> {
    match ty {
        IrType::Literal(LiteralType::String(s)) => vec![s.clone()],
        IrType::Union(vs) => vs
            .iter()
            .flat_map(extract_string_literal_keys)
            .collect(),
        _ => vec![],
    }
}

fn pattern_ident_name(pat: &BindingPattern<'_>) -> Option<String> {
    match pat {
        BindingPattern::BindingIdentifier(id) => Some(id.name.to_string()),
        BindingPattern::AssignmentPattern(ap) => pattern_ident_name(&ap.left),
        _ => None,
    }
}

fn collect_binding_names(pat: &BindingPattern<'_>, out: &mut Vec<String>) {
    match pat {
        BindingPattern::BindingIdentifier(id) => out.push(id.name.to_string()),
        BindingPattern::ObjectPattern(o) => {
            for p in &o.properties {
                collect_binding_names(&p.value, out);
            }
        }
        BindingPattern::ArrayPattern(a) => {
            for el in &a.elements {
                if let Some(bp) = el.as_binding_pattern() {
                    collect_binding_names(bp, out);
                }
            }
        }
        BindingPattern::AssignmentPattern(ap) => collect_binding_names(&ap.left, out),
    }
}

fn property_key_name(key: &PropertyKey<'_>) -> Option<String> {
    match key {
        PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
        PropertyKey::StaticStringLiteral(s) => Some(s.value.as_str().unwrap_or("").to_string()),
        PropertyKey::StaticNumericLiteral(n) => Some(n.value.to_string()),
        _ => None,
    }
}

fn eval_const_string(expr: &Expression<'_>) -> Option<String> {
    match expr {
        Expression::StringLiteral(s) => Some(s.value.as_str().unwrap_or("").to_string()),
        Expression::ParenthesizedExpression(p) => eval_const_string(&p.expression),
        _ => None,
    }
}

fn eval_const_number(expr: &Expression<'_>, known: &HashMap<String, f64>) -> Option<f64> {
    match expr {
        Expression::NumericLiteral(n) => Some(n.value),
        Expression::Identifier(id) => known.get(id.name.as_str()).copied(),
        Expression::UnaryExpression(u) => {
            let v = eval_const_number(&u.argument, known)?;
            match u.operator {
                UnaryOperator::UnaryNegation => Some(-v),
                UnaryOperator::UnaryPlus => Some(v),
                UnaryOperator::BitwiseNot => Some((!(v as i32)) as f64),
                _ => None,
            }
        }
        Expression::BinaryExpression(b) => {
            let l = eval_const_number(&b.left, known)?;
            let r = eval_const_number(&b.right, known)?;
            match b.operator {
                BinaryOperator::Addition => Some(l + r),
                BinaryOperator::Subtraction => Some(l - r),
                BinaryOperator::Multiplication => Some(l * r),
                BinaryOperator::Division => Some(l / r),
                BinaryOperator::ShiftLeft => Some(((l as i32) << (r as i32)) as f64),
                BinaryOperator::ShiftRight => Some(((l as i32) >> (r as i32)) as f64),
                BinaryOperator::BitwiseOR => Some(((l as i32) | (r as i32)) as f64),
                BinaryOperator::BitwiseAnd => Some(((l as i32) & (r as i32)) as f64),
                _ => None,
            }
        }
        Expression::ParenthesizedExpression(p) => eval_const_number(&p.expression, known),
        _ => None,
    }
}

fn stmts_always_exit(stmts: &[IrStmt]) -> bool {
    for s in stmts {
        match s {
            IrStmt::Return(_) | IrStmt::Break(_) | IrStmt::Continue(_) => return true,
            IrStmt::Expr(e) if matches!(e.kind, IrExprKind::Trap(_) | IrExprKind::ProcessExit(_)) => {
                return true;
            }
            IrStmt::Block(inner) if stmts_always_exit(inner) => return true,
            IrStmt::If {
                then_body,
                else_body,
                ..
            } if !else_body.is_empty()
                && stmts_always_exit(then_body)
                && stmts_always_exit(else_body) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}
