use std::collections::BTreeMap;
use wasm_encoder::ValType;

pub type ClassId = usize;
pub type EnumId = usize;
pub type FuncId = usize;
pub type GlobalId = usize;

/// Canonical static type representation across all Solid IR frontends (strictly zero `any`).
#[derive(Debug, Clone, PartialEq)]
pub enum IrType {
    /// 64-bit IEEE 754 float (TypeScript `number`, Go `float64`, Java `double`, Python `float`).
    Number,
    /// Signed 64-bit integer (TypeScript `bigint`, Python `int`, Go `int`/`int64`, Java `long`).
    BigInt,
    /// Signed 32-bit integer (Go `int32`, Java `int`).
    Int32,
    /// Boolean -> `i32` (0 or 1).
    Boolean,
    /// UTF-8 String -> `i32` pointer to `[len: u32, utf8 bytes...]`.
    String,
    /// `void`.
    Void,
    /// `undefined`.
    Undefined,
    /// `null` / `nil` / `None`.
    Null,
    /// `never`.
    Never,
    /// Literal type (`"circle"`, `200`, `true`).
    Literal(LiteralType),
    /// Dynamic typed array/slice/list `T[]` -> `i32` ptr to `[len: u32, cap: u32, data_ptr: u32]`.
    Array(Box<IrType>),
    /// Fixed-length typed tuple `[A, B, ...]` (also used for Go multi-return!) -> `i32` ptr.
    Tuple(Vec<IrType>),
    /// Structural record / object / struct type -> `i32` ptr to sorted-field struct.
    Object(ObjectType),
    /// Nominal class instance type -> `i32` ptr to `[class_id: u32, fields...]`.
    Class(ClassId),
    /// Enum type (numeric -> `f64`, string -> `i32` string ptr).
    Enum(EnumId, EnumKind),
    /// Function / closure type -> `i32` ptr to `[table_idx: u32, env_ptr: u32]`.
    Function(FnSig),
    /// Union type `A | B | ...` (flattened, deduplicated).
    Union(Vec<IrType>),
    /// Unresolved generic type parameter (substituted before codegen).
    TypeParam(String),
}

pub type TsType = IrType;

#[derive(Debug, Clone, PartialEq)]
pub enum LiteralType {
    Number(f64),
    String(String),
    Boolean(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnumKind {
    Numeric,
    String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObjectField {
    pub name: String,
    pub ty: TsType,
    pub optional: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ObjectType {
    /// Fields sorted deterministically by name for canonical memory layout.
    pub fields: BTreeMap<String, ObjectField>,
}

impl ObjectType {
    pub fn empty() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }

    pub fn from_fields(iter: impl IntoIterator<Item = ObjectField>) -> Self {
        let mut fields = BTreeMap::new();
        for f in iter {
            fields.insert(f.name.clone(), f);
        }
        Self { fields }
    }

    pub fn get(&self, name: &str) -> Option<&ObjectField> {
        self.fields.get(name)
    }

    /// Computes canonical linear-memory field offsets and total byte size (8-byte aligned).
    pub fn layout(&self) -> StructLayout {
        let mut fields = Vec::with_capacity(self.fields.len());
        let mut offset = 0u32;
        for f in self.fields.values() {
            let eff_ty = if f.optional {
                TsType::union(vec![f.ty.clone(), TsType::Undefined])
            } else {
                f.ty.clone()
            };
            let (size, align) = eff_ty.mem_size_align();
            offset = align_up(offset, align);
            fields.push(FieldLayout {
                name: f.name.clone(),
                ty: eff_ty,
                offset,
                size,
            });
            offset += size;
        }
        StructLayout {
            fields,
            total_size: align_up(offset.max(4), 8),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct FnSig {
    pub params: Vec<FnParam>,
    pub ret: Box<TsType>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FnParam {
    pub name: String,
    pub ty: TsType,
    pub optional: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldLayout {
    pub name: String,
    pub ty: TsType,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct StructLayout {
    pub fields: Vec<FieldLayout>,
    pub total_size: u32,
}

impl StructLayout {
    pub fn field(&self, name: &str) -> Option<&FieldLayout> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// How a `TsType::Union` is represented in Wasm linear memory / stack.
#[derive(Debug, Clone, PartialEq)]
pub enum UnionRepr {
    /// All variants are `Number` / numeric literals -> direct unboxed `f64`.
    UnboxedNumber,
    /// All variants are `String` / string literals -> direct unboxed `i32` string ptr.
    UnboxedString,
    /// All variants are `Boolean` / boolean literals -> direct unboxed `i32`.
    UnboxedBoolean,
    /// Single non-null pointer type + `null`/`undefined` -> nullable `i32` pointer (0 = null/undef).
    NullablePtr(Box<TsType>),
    /// General tagged union -> `i32` pointer to 16-byte heap box `[tag: u32, pad: u32, payload: u64]`.
    TaggedBox(Vec<TsType>),
}

impl TsType {
    /// Normalizes and flattens a union type.
    pub fn union(raw: Vec<TsType>) -> TsType {
        let mut flat = Vec::new();
        for t in raw {
            match t {
                TsType::Never => {}
                TsType::Union(inner) => {
                    for u in inner {
                        if !flat.contains(&u) {
                            flat.push(u);
                        }
                    }
                }
                other => {
                    if !flat.contains(&other) {
                        flat.push(other);
                    }
                }
            }
        }
        if flat.is_empty() {
            TsType::Never
        } else if flat.len() == 1 {
            flat.pop().unwrap()
        } else {
            TsType::Union(flat)
        }
    }

    /// Widen literal types to their primitive base type.
    pub fn widen(&self) -> TsType {
        match self {
            TsType::Literal(LiteralType::Number(_)) => TsType::Number,
            TsType::Literal(LiteralType::String(_)) => TsType::String,
            TsType::Literal(LiteralType::Boolean(_)) => TsType::Boolean,
            other => other.clone(),
        }
    }

    pub fn is_number_like(&self) -> bool {
        match self {
            TsType::Number | TsType::Literal(LiteralType::Number(_)) => true,
            TsType::Enum(_, EnumKind::Numeric) => true,
            TsType::Union(vs) => !vs.is_empty() && vs.iter().all(|v| v.is_number_like()),
            _ => false,
        }
    }

    pub fn is_string_like(&self) -> bool {
        match self {
            TsType::String | TsType::Literal(LiteralType::String(_)) => true,
            TsType::Enum(_, EnumKind::String) => true,
            TsType::Union(vs) => !vs.is_empty() && vs.iter().all(|v| v.is_string_like()),
            _ => false,
        }
    }

    pub fn is_boolean_like(&self) -> bool {
        match self {
            TsType::Boolean | TsType::Literal(LiteralType::Boolean(_)) => true,
            TsType::Union(vs) => !vs.is_empty() && vs.iter().all(|v| v.is_boolean_like()),
            _ => false,
        }
    }

    pub fn is_nullish(&self) -> bool {
        matches!(self, TsType::Null | TsType::Undefined | TsType::Void)
    }

    /// Creates a nominal branded built-in host handle type (represented as `i32` in Wasm),
    /// e.g. `HttpRequest`, `HttpResponse`, `HttpHeaders`, `HttpQuery`, `FetchResponse`, `WebSocket`.
    pub fn solid_brand(name: &str) -> TsType {
        TsType::Object(ObjectType::from_fields([ObjectField {
            name: "__solid_brand".to_string(),
            ty: TsType::Literal(LiteralType::String(name.to_string())),
            optional: false,
            readonly: true,
        }]))
    }

    /// Returns the solid brand name if this type is a built-in branded host handle type.
    pub fn solid_brand_name(&self) -> Option<&str> {
        if let TsType::Object(obj) = self {
            if let Some(f) = obj.fields.get("__solid_brand") {
                if let TsType::Literal(LiteralType::String(ref s)) = f.ty {
                    return Some(s.as_str());
                }
            }
        }
        None
    }

    pub fn is_solid_brand(&self, name: &str) -> bool {
        self.solid_brand_name() == Some(name)
    }

    pub fn is_heap_ptr(&self) -> bool {
        matches!(
            self,
            TsType::String
                | TsType::Literal(LiteralType::String(_))
                | TsType::Enum(_, EnumKind::String)
                | TsType::Array(_)
                | TsType::Tuple(_)
                | TsType::Object(_)
                | TsType::Class(_)
                | TsType::Function(_)
        )
    }

    /// Computes how a union type is represented at runtime.
    pub fn union_repr(variants: &[TsType]) -> UnionRepr {
        if variants.iter().all(|v| v.is_number_like()) {
            return UnionRepr::UnboxedNumber;
        }
        if variants.iter().all(|v| v.is_string_like()) {
            return UnionRepr::UnboxedString;
        }
        if variants.iter().all(|v| v.is_boolean_like()) {
            return UnionRepr::UnboxedBoolean;
        }
        let non_null: Vec<&TsType> = variants.iter().filter(|v| !v.is_nullish()).collect();
        if non_null.len() == 1 && non_null[0].is_heap_ptr() {
            return UnionRepr::NullablePtr(Box::new(non_null[0].clone()));
        }
        UnionRepr::TaggedBox(variants.to_vec())
    }

    /// Returns the Wasm value type used on the stack / locals / params.
    /// `Void`/`Undefined`/`Never` return `None` for function return types, or `I32` when stored as a value.
    pub fn wasm_val_type(&self) -> Option<ValType> {
        match self {
            TsType::Number
            | TsType::Literal(LiteralType::Number(_))
            | TsType::Enum(_, EnumKind::Numeric) => Some(ValType::F64),
            TsType::BigInt => Some(ValType::I64),
            TsType::Int32
            | TsType::Boolean
            | TsType::Literal(LiteralType::Boolean(_))
            | TsType::String
            | TsType::Literal(LiteralType::String(_))
            | TsType::Enum(_, EnumKind::String)
            | TsType::Null
            | TsType::Array(_)
            | TsType::Tuple(_)
            | TsType::Object(_)
            | TsType::Class(_)
            | TsType::Function(_) => Some(ValType::I32),
            TsType::Union(vs) => match Self::union_repr(vs) {
                UnionRepr::UnboxedNumber => Some(ValType::F64),
                UnionRepr::UnboxedString
                | UnionRepr::UnboxedBoolean
                | UnionRepr::NullablePtr(_)
                | UnionRepr::TaggedBox(_) => Some(ValType::I32),
            },
            TsType::Void | TsType::Undefined | TsType::Never | TsType::TypeParam(_) => None,
        }
    }

    /// Wasm value type when stored in a local, field, or array element (defaults void/undef to `I32`).
    pub fn wasm_storage_type(&self) -> ValType {
        self.wasm_val_type().unwrap_or(ValType::I32)
    }

    /// Byte size and alignment when stored in linear memory (arrays, structs, tuples, classes).
    pub fn mem_size_align(&self) -> (u32, u32) {
        match self.wasm_storage_type() {
            ValType::F64 | ValType::I64 => (8, 8),
            _ => (4, 4),
        }
    }

    /// Computes linear-memory offsets for a tuple's elements.
    pub fn tuple_layout(elems: &[TsType]) -> StructLayout {
        let mut fields = Vec::with_capacity(elems.len());
        let mut offset = 0u32;
        for (i, ty) in elems.iter().enumerate() {
            let (size, align) = ty.mem_size_align();
            offset = align_up(offset, align);
            fields.push(FieldLayout {
                name: i.to_string(),
                ty: ty.clone(),
                offset,
                size,
            });
            offset += size;
        }
        StructLayout {
            fields,
            total_size: align_up(offset.max(4), 8),
        }
    }

    /// Removes `null` and `undefined` from a type (`NonNullable<T>`).
    pub fn non_nullable(&self) -> TsType {
        match self {
            TsType::Union(vs) => {
                let kept: Vec<TsType> = vs.iter().filter(|v| !v.is_nullish()).cloned().collect();
                TsType::union(kept)
            }
            TsType::Null | TsType::Undefined | TsType::Void => TsType::Never,
            other => other.clone(),
        }
    }

    /// Substitutes generic type parameters with concrete type arguments.
    pub fn substitute(&self, map: &BTreeMap<String, TsType>) -> TsType {
        match self {
            TsType::TypeParam(name) => map.get(name).cloned().unwrap_or_else(|| self.clone()),
            TsType::Array(elem) => TsType::Array(Box::new(elem.substitute(map))),
            TsType::Tuple(elems) => {
                TsType::Tuple(elems.iter().map(|e| e.substitute(map)).collect())
            }
            TsType::Object(obj) => TsType::Object(ObjectType {
                fields: obj
                    .fields
                    .iter()
                    .map(|(k, f)| {
                        (
                            k.clone(),
                            ObjectField {
                                name: f.name.clone(),
                                ty: f.ty.substitute(map),
                                optional: f.optional,
                                readonly: f.readonly,
                            },
                        )
                    })
                    .collect(),
            }),
            TsType::Function(sig) => TsType::Function(FnSig {
                params: sig
                    .params
                    .iter()
                    .map(|p| FnParam {
                        name: p.name.clone(),
                        ty: p.ty.substitute(map),
                        optional: p.optional,
                    })
                    .collect(),
                ret: Box::new(sig.ret.substitute(map)),
            }),
            TsType::Union(vs) => TsType::union(vs.iter().map(|v| v.substitute(map)).collect()),
            other => other.clone(),
        }
    }

    /// Checks whether `self` is assignable to `target` given the class hierarchy.
    pub fn is_assignable_to<F>(&self, target: &TsType, is_subclass: &F) -> bool
    where
        F: Fn(ClassId, ClassId) -> bool,
    {
        if self == target || matches!(self, TsType::Never) {
            return true;
        }
        if matches!(target, TsType::Void) && matches!(self, TsType::Undefined) {
            return true;
        }
        if matches!(target, TsType::Undefined) && matches!(self, TsType::Void) {
            return true;
        }
        // Source is union: every variant must be assignable to target
        if let TsType::Union(src_vs) = self {
            return src_vs.iter().all(|v| v.is_assignable_to(target, is_subclass));
        }
        // Target is union: source must be assignable to at least one variant
        if let TsType::Union(dst_vs) = target {
            return dst_vs.iter().any(|v| self.is_assignable_to(v, is_subclass));
        }
        match (self, target) {
            (TsType::Literal(LiteralType::Number(_)), TsType::Number) => true,
            (TsType::Literal(LiteralType::String(_)), TsType::String) => true,
            (TsType::Literal(LiteralType::Boolean(_)), TsType::Boolean) => true,
            (TsType::Enum(_, EnumKind::Numeric), TsType::Number) => true,
            (TsType::Number, TsType::Enum(_, EnumKind::Numeric)) => true,
            (TsType::Literal(LiteralType::Number(_)), TsType::Enum(_, EnumKind::Numeric)) => true,
            (TsType::Enum(_, EnumKind::String), TsType::String) => true,
            (TsType::Literal(LiteralType::String(_)), TsType::Enum(_, EnumKind::String)) => true,
            (TsType::Array(a), TsType::Array(b)) => a.is_assignable_to(b, is_subclass),
            (TsType::Tuple(a), TsType::Tuple(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| x.is_assignable_to(y, is_subclass))
            }
            (TsType::Tuple(a), TsType::Array(elem)) => {
                a.iter().all(|x| x.is_assignable_to(elem, is_subclass))
            }
            (TsType::Object(src), TsType::Object(dst)) => dst.fields.values().all(|df| {
                match src.fields.get(&df.name) {
                    Some(sf) => {
                        let s_ty = if sf.optional {
                            TsType::union(vec![sf.ty.clone(), TsType::Undefined])
                        } else {
                            sf.ty.clone()
                        };
                        let d_ty = if df.optional {
                            TsType::union(vec![df.ty.clone(), TsType::Undefined])
                        } else {
                            df.ty.clone()
                        };
                        s_ty.is_assignable_to(&d_ty, is_subclass)
                    }
                    None => df.optional || df.ty.is_assignable_to(&TsType::Undefined, is_subclass),
                }
            }),
            (TsType::Class(sub), TsType::Class(sup)) => *sub == *sup || is_subclass(*sub, *sup),
            (TsType::Function(a), TsType::Function(b)) => {
                a.params.len() <= b.params.len()
                    && a.params
                        .iter()
                        .zip(b.params.iter())
                        .all(|(pa, pb)| pb.ty.is_assignable_to(&pa.ty, is_subclass))
                    && (matches!(*b.ret, TsType::Void)
                        || a.ret.is_assignable_to(&b.ret, is_subclass))
            }
            _ => false,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            TsType::Number => "number".to_string(),
            TsType::Boolean => "boolean".to_string(),
            TsType::String => "string".to_string(),
            TsType::BigInt => "bigint".to_string(),
            TsType::Int32 => "int32".to_string(),
            TsType::Void => "void".to_string(),
            TsType::Undefined => "undefined".to_string(),
            TsType::Null => "null".to_string(),
            TsType::Never => "never".to_string(),
            TsType::Literal(LiteralType::Number(n)) => format!("{n}"),
            TsType::Literal(LiteralType::String(s)) => format!("{s:?}"),
            TsType::Literal(LiteralType::Boolean(b)) => format!("{b}"),
            TsType::Array(t) => format!("{}[]", t.display_name()),
            TsType::Tuple(ts) => {
                let inner: Vec<_> = ts.iter().map(|t| t.display_name()).collect();
                format!("[{}]", inner.join(", "))
            }
            TsType::Object(o) => {
                let fs: Vec<_> = o
                    .fields
                    .values()
                    .map(|f| {
                        let opt = if f.optional { "?" } else { "" };
                        format!("{}{}: {}", f.name, opt, f.ty.display_name())
                    })
                    .collect();
                format!("{{ {} }}", fs.join("; "))
            }
            TsType::Class(id) => format!("Class#{id}"),
            TsType::Enum(id, _) => format!("Enum#{id}"),
            TsType::Function(sig) => {
                let ps: Vec<_> = sig
                    .params
                    .iter()
                    .map(|p| format!("{}: {}", p.name, p.ty.display_name()))
                    .collect();
                format!("({}) => {}", ps.join(", "), sig.ret.display_name())
            }
            TsType::Union(vs) => {
                let inner: Vec<_> = vs.iter().map(|v| v.display_name()).collect();
                inner.join(" | ")
            }
            TsType::TypeParam(n) => n.clone(),
        }
    }
}

pub fn align_up(val: u32, align: u32) -> u32 {
    if align <= 1 {
        val
    } else {
        (val + align - 1) & !(align - 1)
    }
}
