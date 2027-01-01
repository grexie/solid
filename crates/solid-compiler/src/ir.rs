use crate::types::{ClassId, FieldLayout, FnSig, FuncId, GlobalId, IrType, StructLayout};

/// Fully type-checked, monomorphized canonical Solid Intermediate Representation.
/// Produced by any canonical-IR language frontend (`--typescript`, `--go`, `--java`, `--python`)
/// and consumed by the shared compact Wasm backend and WASI Preview 2 component encoder.
#[derive(Debug, Clone)]
pub struct IrProgram {
    pub globals: Vec<IrGlobal>,
    pub classes: Vec<IrClass>,
    pub functions: Vec<IrFunction>,
    /// Top-level initialization statements executed in topological module order.
    pub init_stmts: Vec<IrStmt>,
    /// Optional `main()` entry function exported by the entry module.
    pub main_func: Option<FuncId>,
    /// Top-level typed functions exported by the entry module (for Component Model exports).
    pub exports: Vec<IrExport>,
    /// Tracks which WASI Preview 2 capabilities the program actually uses.
    pub wasi_usage: WasiUsage,
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "plugin", derive(serde::Serialize, serde::Deserialize))]
pub struct WasiUsage {
    pub stdout: bool,
    pub stderr: bool,
    pub exit: bool,
    pub args: bool,
    pub env: bool,
    #[cfg_attr(feature = "plugin", serde(default))]
    pub http_handler: bool,
    #[cfg_attr(feature = "plugin", serde(default))]
    pub http_client: bool,
    #[cfg_attr(feature = "plugin", serde(default))]
    pub ws_client: bool,
}

/// Calling convention for an HTTP handler function (`handleRequest` / `handle_request`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpParamMode {
    /// `()` — 0 parameters; request data accessed via `http_*` builtins.
    None,
    /// `(path: String)` — passes full `path?query` (backward compatible).
    Path,
    /// `(method: String, path: String)` — passes method and `path?query` (backward compatible).
    MethodPath,
    /// `(req: HttpRequest)` — passes branded request handle (`1`).
    RequestObj,
    /// `(req: HttpRequest, res: HttpResponse)` — passes branded handles (`1`, `1`).
    RequestResponseObj,
}

/// Detected WebSocket lifecycle handler (`onWsConnect`, `onWsMessage`, `onWsDisconnect`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsHandlerSpec {
    pub func_id: FuncId,
    /// 0 = `()`, 1 = `(msg_or_conn: String)`, 2 = `(conn_id: String, msg: String)`,
    /// 3 = `(conn_id: String, msg: String, opcode: String)`.
    pub param_count: usize,
    pub returns_string: bool,
    pub is_req_res: bool,
}

/// Detected HTTP / WebSocket handler specification in an `IrProgram` for
/// `wasi:http/incoming-handler@0.2.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHandlerSpec {
    pub func_id: Option<FuncId>,
    pub param_mode: HttpParamMode,
    /// `true` when the handler returns `IrType::String` directly.
    pub returns_string: bool,
    /// `true` when the handler returns a `Response` / `HttpResponse` handle (already flushed!).
    pub returns_response: bool,
    pub ws_connect: Option<WsHandlerSpec>,
    pub ws_message: Option<WsHandlerSpec>,
    pub ws_disconnect: Option<WsHandlerSpec>,
}

impl IrProgram {
    /// Detects an HTTP request handler (`handle_request`, `handleRequest`, `HandleRequest`,
    /// `http_handler`, `serve_http`) and/or inbound WebSocket handlers (`onWsConnect`,
    /// `onWsMessage`, `onWsDisconnect`, `on_ws_*`, `ws_*`) so Solid compiles the component to
    /// export `wasi:http/incoming-handler@0.2.0`.
    pub fn find_http_handler(&self) -> Option<HttpHandlerSpec> {
        let mut http_fn: Option<(FuncId, HttpParamMode, bool, bool)> = None;
        let mut ws_connect: Option<WsHandlerSpec> = None;
        let mut ws_message: Option<WsHandlerSpec> = None;
        let mut ws_disconnect: Option<WsHandlerSpec> = None;

        for f in &self.functions {
            let base = f.name.rsplit(['.', ':']).next().unwrap_or(&f.name);
            let norm: String = base
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();

            if http_fn.is_none()
                && matches!(norm.as_str(), "handlerequest" | "httphandler" | "servehttp")
            {
                let returns_string = matches!(f.ret, IrType::String);
                let returns_response = f.ret.is_solid_brand("HttpResponse");
                let returns_void = matches!(f.ret, IrType::Void | IrType::Undefined);
                if returns_string || returns_void || returns_response {
                    let param_mode = if f.params.is_empty() {
                        Some(HttpParamMode::None)
                    } else if f.params.len() == 1 && f.params[0].1.is_solid_brand("HttpRequest") {
                        Some(HttpParamMode::RequestObj)
                    } else if f.params.len() == 2
                        && f.params[0].1.is_solid_brand("HttpRequest")
                        && f.params[1].1.is_solid_brand("HttpResponse")
                    {
                        Some(HttpParamMode::RequestResponseObj)
                    } else if f.params.len() == 1 && matches!(f.params[0].1, IrType::String) {
                        Some(HttpParamMode::Path)
                    } else if f.params.len() == 2
                        && matches!(f.params[0].1, IrType::String)
                        && matches!(f.params[1].1, IrType::String)
                    {
                        Some(HttpParamMode::MethodPath)
                    } else {
                        None
                    };
                    if let Some(mode) = param_mode {
                        http_fn = Some((f.id, mode, returns_string, returns_response));
                    }
                }
            }

            let ws_slot = match norm.as_str() {
                "onwsconnect" | "wsconnect" | "handlewsconnect" => Some(&mut ws_connect),
                "onwsmessage" | "wsmessage" | "handlewsmessage" => Some(&mut ws_message),
                "onwsdisconnect" | "wsdisconnect" | "handlewsdisconnect" => {
                    Some(&mut ws_disconnect)
                }
                _ => None,
            };
            if let Some(slot) = ws_slot {
                if slot.is_none() {
                    let returns_string = matches!(f.ret, IrType::String);
                    let returns_void = matches!(f.ret, IrType::Void | IrType::Undefined);
                    if returns_string || returns_void {
                        let is_req_res = f.params.len() == 2
                            && f.params[0].1.is_solid_brand("HttpRequest")
                            && f.params[1].1.is_solid_brand("HttpResponse");
                        let all_str = f.params.iter().all(|(_, t)| matches!(t, IrType::String));
                        if is_req_res || (all_str && f.params.len() <= 3) {
                            *slot = Some(WsHandlerSpec {
                                func_id: f.id,
                                param_count: f.params.len(),
                                returns_string,
                                is_req_res,
                            });
                        }
                    }
                }
            }
        }

        if http_fn.is_none()
            && ws_connect.is_none()
            && ws_message.is_none()
            && ws_disconnect.is_none()
        {
            return None;
        }
        let (func_id, param_mode, returns_string, returns_response) = match http_fn {
            Some((id, mode, rs, rr)) => (Some(id), mode, rs, rr),
            None => (None, HttpParamMode::None, false, false),
        };
        Some(HttpHandlerSpec {
            func_id,
            param_mode,
            returns_string,
            returns_response,
            ws_connect,
            ws_message,
            ws_disconnect,
        })
    }
}

#[derive(Debug, Clone)]
pub struct IrGlobal {
    pub id: GlobalId,
    pub name: String,
    pub ty: IrType,
    pub mutable: bool,
}

#[derive(Debug, Clone)]
pub struct IrClass {
    pub id: ClassId,
    pub name: String,
    pub parent: Option<ClassId>,
    /// All instance fields in memory order (parent fields first, offset starts at 4 after class_id header).
    pub fields: Vec<FieldLayout>,
    pub total_size: u32,
    pub constructor: Option<FuncId>,
    pub methods: Vec<(String, FuncId)>,
}

impl IrClass {
    pub fn field(&self, name: &str) -> Option<&FieldLayout> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn method(&self, name: &str) -> Option<FuncId> {
        self.methods
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, id)| *id)
    }
}

#[derive(Debug, Clone)]
pub struct IrExport {
    pub name: String,
    pub func_id: FuncId,
    pub sig: FnSig,
}

#[derive(Debug, Clone)]
pub struct IrFunction {
    pub id: FuncId,
    pub name: String,
    /// Parameters (for closures, param 0 is `env_ptr: i32`; for methods, param 0 is `this: i32`).
    pub params: Vec<(String, IrType)>,
    pub ret: IrType,
    pub locals: Vec<(String, IrType)>,
    pub body: Vec<IrStmt>,
    /// Whether this function is invoked through the indirect call table (closures / fn values).
    pub is_closure: bool,
    /// Number of captured variables in env struct (when `is_closure` is true).
    pub env_layout: Option<StructLayout>,
}

#[derive(Debug, Clone)]
pub enum IrStmt {
    Let {
        local: u32,
        ty: IrType,
        init: IrExpr,
    },
    SetGlobal {
        global: GlobalId,
        ty: IrType,
        value: IrExpr,
    },
    Expr(IrExpr),
    Block(Vec<IrStmt>),
    If {
        cond: IrExpr,
        then_body: Vec<IrStmt>,
        else_body: Vec<IrStmt>,
    },
    While {
        label: Option<String>,
        cond: IrExpr,
        body: Vec<IrStmt>,
    },
    DoWhile {
        label: Option<String>,
        body: Vec<IrStmt>,
        cond: IrExpr,
    },
    For {
        label: Option<String>,
        init: Option<Box<IrStmt>>,
        cond: Option<IrExpr>,
        update: Option<IrExpr>,
        body: Vec<IrStmt>,
    },
    Break(Option<String>),
    Continue(Option<String>),
    Return(Option<IrExpr>),
}

#[derive(Debug, Clone)]
pub struct IrExpr {
    pub ty: IrType,
    pub kind: IrExprKind,
}

impl IrExpr {
    pub fn new(ty: IrType, kind: IrExprKind) -> Self {
        Self { ty, kind }
    }
}

#[derive(Debug, Clone)]
pub enum IrExprKind {
    Number(f64),
    Int32(i32),
    Bool(bool),
    String(String),
    BigInt(i64),
    Null,
    Undefined,

    LocalGet(u32),
    LocalSet(u32, Box<IrExpr>),
    GlobalGet(GlobalId),
    GlobalSet(GlobalId, Box<IrExpr>),

    /// Explicit numeric cast between f64 / i64 / i32
    CastNumber {
        expr: Box<IrExpr>,
        target: IrType,
    },

    /// Unary operations
    Unary {
        op: UnaryOp,
        expr: Box<IrExpr>,
    },
    /// Binary operations (typed!)
    Binary {
        op: BinaryOp,
        left: Box<IrExpr>,
        right: Box<IrExpr>,
    },
    /// Short-circuit logical `&&` / `||`
    Logical {
        op: LogicalOp,
        left: Box<IrExpr>,
        right: Box<IrExpr>,
    },
    /// Ternary `cond ? then_expr : else_expr`
    Conditional {
        cond: Box<IrExpr>,
        then_expr: Box<IrExpr>,
        else_expr: Box<IrExpr>,
    },
    /// Sequence `(a, b)`
    Sequence(Vec<IrExpr>),

    /// Direct call to a known function
    Call {
        func: FuncId,
        args: Vec<IrExpr>,
    },
    /// Indirect call through a closure `[fn_table_idx: u32, env_ptr: u32]`
    CallClosure {
        callee: Box<IrExpr>,
        args: Vec<IrExpr>,
        sig: FnSig,
    },
    /// Construct a closure value `[fn_table_idx, env_ptr]`
    MakeClosure {
        func: FuncId,
        captures: Vec<(u32, IrType, IrExpr)>, // (offset, ty, value)
        env_size: u32,
    },

    /// Heap object construction
    ObjectLit {
        layout: StructLayout,
        fields: Vec<(u32, IrType, IrExpr)>, // (offset, field_ty, value)
    },
    /// Read field from object or tuple at known byte offset
    FieldGet {
        object: Box<IrExpr>,
        offset: u32,
    },
    /// Write field of object or tuple at known byte offset
    FieldSet {
        object: Box<IrExpr>,
        offset: u32,
        value: Box<IrExpr>,
    },
    /// Coerce structural object from `src_layout` to `dst_layout`
    CoerceObject {
        expr: Box<IrExpr>,
        src_layout: StructLayout,
        dst_layout: StructLayout,
    },

    /// Class instantiation (`new ClassName(args...)`)
    NewClass {
        class_id: ClassId,
        args: Vec<IrExpr>,
    },
    /// Runtime `instanceof` check using class_id header & valid subclass IDs
    InstanceOf {
        expr: Box<IrExpr>,
        valid_class_ids: Vec<u32>,
    },

    /// Array literal `[e0, e1, ...]`
    ArrayLit {
        elem_ty: IrType,
        elements: Vec<IrExpr>,
    },
    /// Array element get `arr[idx]`
    ArrayGet {
        array: Box<IrExpr>,
        index: Box<IrExpr>,
        elem_ty: IrType,
    },
    /// Array element set `arr[idx] = val`
    ArraySet {
        array: Box<IrExpr>,
        index: Box<IrExpr>,
        value: Box<IrExpr>,
        elem_ty: IrType,
    },
    /// Array length `arr.length`
    ArrayLen(Box<IrExpr>),
    /// Array methods
    ArrayPush {
        array: Box<IrExpr>,
        value: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArrayPop {
        array: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArraySlice {
        array: Box<IrExpr>,
        start: Box<IrExpr>,
        end: Option<Box<IrExpr>>,
        elem_ty: IrType,
    },
    ArrayJoin {
        array: Box<IrExpr>,
        sep: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArrayIndexOf {
        array: Box<IrExpr>,
        needle: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArrayReverse {
        array: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArrayConcat {
        left: Box<IrExpr>,
        right: Box<IrExpr>,
        elem_ty: IrType,
    },
    /// Higher-order array methods: map, filter, reduce, forEach, some, every
    ArrayMap {
        array: Box<IrExpr>,
        callback: Box<IrExpr>,
        src_elem: IrType,
        dst_elem: IrType,
    },
    ArrayFilter {
        array: Box<IrExpr>,
        callback: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArrayReduce {
        array: Box<IrExpr>,
        callback: Box<IrExpr>,
        init: Box<IrExpr>,
        elem_ty: IrType,
        acc_ty: IrType,
    },
    ArrayForEach {
        array: Box<IrExpr>,
        callback: Box<IrExpr>,
        elem_ty: IrType,
    },
    ArraySomeEvery {
        array: Box<IrExpr>,
        callback: Box<IrExpr>,
        elem_ty: IrType,
        is_every: bool,
    },

    /// String operations
    StringConcat(Box<IrExpr>, Box<IrExpr>),
    StringLen(Box<IrExpr>),
    StringEq(Box<IrExpr>, Box<IrExpr>),
    StringCmp(Box<IrExpr>, Box<IrExpr>),
    StringSlice {
        s: Box<IrExpr>,
        start: Box<IrExpr>,
        end: Option<Box<IrExpr>>,
    },
    StringIndexOf {
        s: Box<IrExpr>,
        needle: Box<IrExpr>,
    },
    StringStartsEndsWith {
        s: Box<IrExpr>,
        needle: Box<IrExpr>,
        is_ends: bool,
    },
    StringCharCodeAt {
        s: Box<IrExpr>,
        index: Box<IrExpr>,
    },
    StringCharAt {
        s: Box<IrExpr>,
        index: Box<IrExpr>,
    },
    StringTransform {
        s: Box<IrExpr>,
        op: StringTransformOp,
    },
    StringRepeat {
        s: Box<IrExpr>,
        count: Box<IrExpr>,
    },
    StringReplace {
        s: Box<IrExpr>,
        from: Box<IrExpr>,
        to: Box<IrExpr>,
        all: bool,
    },
    StringSplit {
        s: Box<IrExpr>,
        sep: Box<IrExpr>,
    },
    StringFromCharCode(Box<IrExpr>),

    /// Formatting & conversions
    ToString(Box<IrExpr>),
    NumberToFixed(Box<IrExpr>, Box<IrExpr>),
    ParseFloat(Box<IrExpr>),
    ParseInt(Box<IrExpr>, Option<Box<IrExpr>>),
    IsNaN(Box<IrExpr>),
    IsFinite(Box<IrExpr>),
    IsInteger(Box<IrExpr>),
    Truthy(Box<IrExpr>),
    TypeOf(Box<IrExpr>),
    JsonStringify(Box<IrExpr>),

    /// Union boxing, unboxing, tag checking, and common field access
    UnionBox {
        expr: Box<IrExpr>,
        tag: u32,
    },
    UnionUnbox {
        expr: Box<IrExpr>,
        target_ty: IrType,
    },
    UnionTag(Box<IrExpr>),
    /// Access a common field across a tagged union of objects/classes
    UnionFieldGet {
        expr: Box<IrExpr>,
        variants: Vec<(u32, u32, IrType)>,
    },

    /// Math builtins
    MathUnary(MathUnaryOp, Box<IrExpr>),
    MathBinary(MathBinaryOp, Box<IrExpr>, Box<IrExpr>),

    /// WASI host interactions
    ConsoleLog {
        is_stderr: bool,
        args: Vec<IrExpr>,
    },
    ProcessExit(Box<IrExpr>),
    ProcessArgs,
    ProcessEnvGet(Box<IrExpr>),

    /// Inbound HTTP request/response & streaming operations (WASI HTTP incoming-handler)
    HttpMethod,
    HttpPath,
    HttpPathWithQuery,
    HttpQueryRaw,
    HttpQueryGet(Box<IrExpr>),
    HttpReqHeader(Box<IrExpr>),
    HttpReqBody,
    HttpReqBodyRead(Box<IrExpr>),
    HttpRespSetStatus(Box<IrExpr>),
    HttpRespSetHeader {
        name: Box<IrExpr>,
        value: Box<IrExpr>,
        append: bool,
    },
    HttpRespWrite(Box<IrExpr>),

    /// Outbound HTTP client operations (`wasi:http/outgoing-handler@0.2.0`)
    HttpFetchOpen {
        method: Box<IrExpr>,
        url: Box<IrExpr>,
        headers: Box<IrExpr>,
        body: Box<IrExpr>,
    },
    HttpFetchAll {
        method: Box<IrExpr>,
        url: Box<IrExpr>,
        headers: Box<IrExpr>,
        body: Box<IrExpr>,
    },
    HttpFetchStatus,
    HttpFetchHeader(Box<IrExpr>),
    HttpFetchRead(Box<IrExpr>),
    HttpFetchReadAll,
    HttpFetchClose,

    /// Outbound WebSocket client operations (`solid:net/websocket@0.1.0`)
    WsConnect {
        url: Box<IrExpr>,
        headers: Box<IrExpr>,
    },
    WsSend {
        handle: Box<IrExpr>,
        message: Box<IrExpr>,
        is_binary: bool,
    },
    WsRecv {
        handle: Box<IrExpr>,
        timeout_ms: Box<IrExpr>,
    },
    WsRecvOk,
    WsClose(Box<IrExpr>),

    /// Universal JSON & URL-encoded form encode/decode (usable on strings & HTTP body streams)
    JsonEncode(Box<IrExpr>),
    JsonGet {
        json: Box<IrExpr>,
        path: Box<IrExpr>,
    },
    JsonHas {
        json: Box<IrExpr>,
        path: Box<IrExpr>,
    },
    JsonLen {
        json: Box<IrExpr>,
        path: Box<IrExpr>,
    },
    JsonSet {
        obj: Box<IrExpr>,
        key: Box<IrExpr>,
        value: Box<IrExpr>,
        raw: bool,
    },
    UrlEncode(Box<IrExpr>),
    UrlDecode(Box<IrExpr>),
    FormGet {
        form: Box<IrExpr>,
        key: Box<IrExpr>,
    },
    FormHas {
        form: Box<IrExpr>,
        key: Box<IrExpr>,
    },
    FormAppend {
        form: Box<IrExpr>,
        key: Box<IrExpr>,
        value: Box<IrExpr>,
    },
    HttpRespWriteJson {
        value: Box<IrExpr>,
        raw_if_json_str: bool,
    },
    HttpRespWriteForm(Box<IrExpr>),
    HttpRespWriteFormField {
        key: Box<IrExpr>,
        value: Box<IrExpr>,
    },

    /// Unconditional trap (for `throw` / `panic` / `never`)
    Trap(Option<Box<IrExpr>>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    BitNot,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Pow,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    Ushr,
    Eq,
    Neq,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalOp {
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringTransformOp {
    Trim,
    ToUpper,
    ToLower,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MathUnaryOp {
    Abs,
    Sqrt,
    Floor,
    Ceil,
    Trunc,
    Round,
    Sign,
    Sin,
    Cos,
    Tan,
    Exp,
    Log,
    Clz32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MathBinaryOp {
    Min,
    Max,
    Pow,
    Imul,
    Hypot,
}
