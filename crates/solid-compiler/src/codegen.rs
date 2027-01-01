#[path = "codegen_net.rs"]
mod codegen_net;

use crate::component::{is_wit_exportable_sig, to_wit_kebab};
use crate::error::{CompilerError, CompilerResult};
use crate::ir::*;
use crate::types::{align_up, EnumKind, FuncId, IrType, LiteralType, UnionRepr};
use std::collections::{HashMap, HashSet};
use wasm_encoder::{
    BlockType, CodeSection, ConstExpr, DataSection, ElementSection, Elements, EntityType,
    ExportKind, ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection,
    Instruction, MemArg, MemorySection, MemoryType, Module, RefType, TableSection, TableType,
    TypeSection, ValType,
};

/// Compiles a canonical `IrProgram` into a compact, self-contained core WebAssembly module.
pub fn compile_ir_to_wasm(program: &IrProgram) -> CompilerResult<Vec<u8>> {
    let mut ctx = CodegenCtx::new(program);
    ctx.compile()
}

struct CodegenCtx<'a> {
    program: &'a IrProgram,
    // Interned string pool: text -> offset in linear memory
    strings: HashMap<String, u32>,
    data_buf: Vec<u8>,
    data_base: u32,

    // Type table deduplication
    types: Vec<(Vec<ValType>, Vec<ValType>)>,
    type_map: HashMap<(Vec<ValType>, Vec<ValType>), u32>,

    // Imports
    imports: Vec<ImportEntry>,
    wasi_get_stdout: Option<u32>,
    wasi_get_stderr: Option<u32>,
    wasi_write_flush: Option<u32>,
    wasi_drop_stream: Option<u32>,
    wasi_in_blocking_read: Option<u32>,
    wasi_drop_in_stream: Option<u32>,
    wasi_drop_io_error: Option<u32>,
    wasi_poll_block: Option<u32>,
    wasi_drop_pollable: Option<u32>,
    wasi_exit: Option<u32>,
    wasi_get_args: Option<u32>,
    wasi_get_env: Option<u32>,
    // WASI HTTP Preview 2 imports (inbound handler and/or outbound client)
    http_handler: Option<HttpHandlerSpec>,
    wasi_http_fields_new: Option<u32>,
    wasi_http_fields_append: Option<u32>,
    wasi_http_fields_set: Option<u32>,
    wasi_http_fields_get: Option<u32>,
    wasi_http_fields_has: Option<u32>,
    wasi_http_drop_fields: Option<u32>,
    wasi_http_outgoing_resp_new: Option<u32>,
    wasi_http_outgoing_resp_set_status: Option<u32>,
    wasi_http_outgoing_resp_body: Option<u32>,
    wasi_http_response_outparam_set: Option<u32>,
    wasi_http_outgoing_body_write: Option<u32>,
    wasi_http_outgoing_body_finish: Option<u32>,
    wasi_http_drop_incoming_req: Option<u32>,
    wasi_http_req_path: Option<u32>,
    wasi_http_req_method: Option<u32>,
    wasi_http_req_headers: Option<u32>,
    wasi_http_req_consume: Option<u32>,
    wasi_http_incoming_body_stream: Option<u32>,
    wasi_http_drop_incoming_body: Option<u32>,
    // Outbound HTTP imports (`wasi:http/outgoing-handler@0.2.0`)
    wasi_http_outgoing_req_new: Option<u32>,
    wasi_http_outgoing_req_set_method: Option<u32>,
    wasi_http_outgoing_req_set_scheme: Option<u32>,
    wasi_http_outgoing_req_set_authority: Option<u32>,
    wasi_http_outgoing_req_set_path: Option<u32>,
    wasi_http_outgoing_req_body: Option<u32>,
    wasi_http_drop_outgoing_req: Option<u32>,
    wasi_http_outgoing_handle: Option<u32>,
    wasi_http_future_subscribe: Option<u32>,
    wasi_http_future_get: Option<u32>,
    wasi_http_drop_future: Option<u32>,
    wasi_http_incoming_resp_status: Option<u32>,
    wasi_http_incoming_resp_headers: Option<u32>,
    wasi_http_incoming_resp_consume: Option<u32>,
    wasi_http_drop_incoming_resp: Option<u32>,
    // Outbound WebSocket imports (`solid:net/websocket@0.1.0`)
    solid_ws_connect: Option<u32>,
    solid_ws_send: Option<u32>,
    solid_ws_recv: Option<u32>,
    solid_ws_close: Option<u32>,

    // Builtin helper function indices
    fn_alloc: u32,
    fn_cabi_realloc: u32,
    fn_str_concat: u32,
    fn_str_eq: u32,
    fn_str_cmp: u32,
    fn_str_slice: u32,
    fn_str_index_of: u32,
    fn_str_starts_ends: u32,
    fn_str_transform: u32,
    fn_str_repeat: u32,
    fn_str_replace: u32,
    fn_str_split: u32,
    fn_str_from_char_code: u32,
    fn_f64_to_str: u32,
    fn_f64_to_fixed: u32,
    fn_i64_to_str: u32,
    fn_parse_float: u32,
    fn_parse_int: u32,
    fn_pow_f64: u32,
    fn_exp_f64: u32,
    fn_ln_f64: u32,
    fn_sin_f64: u32,
    fn_cos_f64: u32,
    fn_arr_new: u32,
    fn_arr_grow: u32,
    fn_arr_slice: u32,
    fn_arr_concat: u32,
    fn_arr_reverse: u32,
    fn_url_encode: u32,
    fn_url_decode_raw: u32,
    fn_form_get_raw: u32,
    fn_form_append: u32,
    fn_json_escape_str: u32,
    fn_json_skip_ws: u32,
    fn_json_skip_val: u32,
    fn_json_unescape: u32,
    fn_json_query: u32,
    fn_json_set: u32,
    fn_write_stream: Option<u32>,
    fn_http_fields_get: Option<u32>,
    fn_http_req_path: Option<u32>,
    fn_http_req_query_raw: Option<u32>,
    fn_http_req_query_get: Option<u32>,
    fn_http_req_header: Option<u32>,
    fn_http_req_body_read: Option<u32>,
    fn_http_req_body_all: Option<u32>,
    fn_http_resp_set_status: Option<u32>,
    fn_http_resp_set_header: Option<u32>,
    fn_http_resp_flush: Option<u32>,
    fn_http_resp_write: Option<u32>,
    fn_http_resp_write_form_field: Option<u32>,
    fn_http_fetch_close: Option<u32>,
    fn_http_fetch_open: Option<u32>,
    fn_http_fetch_header: Option<u32>,
    fn_http_fetch_read: Option<u32>,
    fn_http_fetch_read_all: Option<u32>,
    fn_http_fetch_all: Option<u32>,
    fn_ws_connect: Option<u32>,
    fn_ws_recv: Option<u32>,

    // User function mapping: Ir FuncId -> Wasm func index
    user_fn_base: u32,
    // Entrypoint wasi:cli/run#run function index
    fn_entry_run: u32,
    // HTTP entrypoint functions (when http_handler is Some)
    fn_http_init: Option<u32>,
    fn_http_handle: Option<u32>,
    // Indirect function table: Ir FuncId -> table slot index
    closure_table_slots: HashMap<FuncId, u32>,
    closure_table_funcs: Vec<u32>,

    // Globals: 0 is $__heap_ptr, 1.. are program globals, followed by internal runtime globals
    heap_ptr_global: u32,
    user_global_base: u32,
    extra_globals_count: u32,
    http_init_done_global: Option<u32>,
    http_capture_active_global: Option<u32>,
    http_capture_str_global: Option<u32>,
    http_req_handle_global: Option<u32>,
    http_req_method_global: Option<u32>,
    http_req_path_query_global: Option<u32>,
    http_req_body_handle_global: Option<u32>,
    http_req_stream_handle_global: Option<u32>,
    http_req_body_eof_global: Option<u32>,
    http_req_body_cache_global: Option<u32>,
    http_resp_outparam_global: Option<u32>,
    http_resp_status_global: Option<u32>,
    http_resp_headers_global: Option<u32>,
    http_resp_sent_global: Option<u32>,
    http_resp_body_global: Option<u32>,
    http_resp_stream_global: Option<u32>,
    http_resp_form_started_global: Option<u32>,
    http_client_status_global: Option<u32>,
    http_client_resp_global: Option<u32>,
    http_client_body_global: Option<u32>,
    http_client_stream_global: Option<u32>,
    http_client_eof_global: Option<u32>,
    http_client_body_cache_global: Option<u32>,
    ws_last_ok_global: Option<u32>,

    // Pre-interned HTTP / WS / Form strings
    str_hdr_ct: u32,
    str_ct_text: u32,
    str_ct_json: u32,
    str_ct_html: u32,
    str_ct_form: u32,
    str_slash: u32,
    str_eq: u32,
    str_amp: u32,
    str_comma_space: u32,
    str_http_prefix: u32,
    str_https_prefix: u32,
    str_ws_prefix: u32,
    str_ws_connect_path: u32,
    str_ws_message_path: u32,
    str_ws_disconnect_path: u32,
    str_hdr_ws_conn_id: u32,
    str_hdr_ws_path: u32,
    str_hdr_ws_opcode: u32,
    str_qp_ws_conn_id: u32,
    str_qp_ws_path: u32,
    str_qp_ws_opcode: u32,
    str_http_methods: [u32; 9],

    // Pre-interned common strings
    str_empty: u32,
    str_space: u32,
    str_newline: u32,
    str_true: u32,
    str_false: u32,
    str_null: u32,
    str_undefined: u32,
    str_nan: u32,
    str_inf: u32,
    str_neg_inf: u32,
    str_zero: u32,
    str_lbracket: u32,
    str_rbracket: u32,
    str_lbrace: u32,
    str_rbrace: u32,
    str_comma: u32,
    str_colon: u32,
    str_quote: u32,
}

struct ImportEntry {
    module: String,
    name: String,
    type_idx: u32,
}

#[derive(Debug, Clone)]
struct LoopFrame {
    label: Option<String>,
    break_depth: u32,
    continue_depth: u32,
}

impl<'a> CodegenCtx<'a> {
    fn new(program: &'a IrProgram) -> Self {
        let mut ctx = Self {
            program,
            strings: HashMap::new(),
            data_buf: Vec::new(),
            data_base: 64,
            types: Vec::new(),
            type_map: HashMap::new(),
            imports: Vec::new(),
            wasi_get_stdout: None,
            wasi_get_stderr: None,
            wasi_write_flush: None,
            wasi_drop_stream: None,
            wasi_in_blocking_read: None,
            wasi_drop_in_stream: None,
            wasi_drop_io_error: None,
            wasi_poll_block: None,
            wasi_drop_pollable: None,
            wasi_exit: None,
            wasi_get_args: None,
            wasi_get_env: None,
            http_handler: program.find_http_handler(),
            wasi_http_fields_new: None,
            wasi_http_fields_append: None,
            wasi_http_fields_set: None,
            wasi_http_fields_get: None,
            wasi_http_fields_has: None,
            wasi_http_drop_fields: None,
            wasi_http_outgoing_resp_new: None,
            wasi_http_outgoing_resp_set_status: None,
            wasi_http_outgoing_resp_body: None,
            wasi_http_response_outparam_set: None,
            wasi_http_outgoing_body_write: None,
            wasi_http_outgoing_body_finish: None,
            wasi_http_drop_incoming_req: None,
            wasi_http_req_path: None,
            wasi_http_req_method: None,
            wasi_http_req_headers: None,
            wasi_http_req_consume: None,
            wasi_http_incoming_body_stream: None,
            wasi_http_drop_incoming_body: None,
            wasi_http_outgoing_req_new: None,
            wasi_http_outgoing_req_set_method: None,
            wasi_http_outgoing_req_set_scheme: None,
            wasi_http_outgoing_req_set_authority: None,
            wasi_http_outgoing_req_set_path: None,
            wasi_http_outgoing_req_body: None,
            wasi_http_drop_outgoing_req: None,
            wasi_http_outgoing_handle: None,
            wasi_http_future_subscribe: None,
            wasi_http_future_get: None,
            wasi_http_drop_future: None,
            wasi_http_incoming_resp_status: None,
            wasi_http_incoming_resp_headers: None,
            wasi_http_incoming_resp_consume: None,
            wasi_http_drop_incoming_resp: None,
            solid_ws_connect: None,
            solid_ws_send: None,
            solid_ws_recv: None,
            solid_ws_close: None,
            fn_alloc: 0,
            fn_cabi_realloc: 0,
            fn_str_concat: 0,
            fn_str_eq: 0,
            fn_str_cmp: 0,
            fn_str_slice: 0,
            fn_str_index_of: 0,
            fn_str_starts_ends: 0,
            fn_str_transform: 0,
            fn_str_repeat: 0,
            fn_str_replace: 0,
            fn_str_split: 0,
            fn_str_from_char_code: 0,
            fn_f64_to_str: 0,
            fn_f64_to_fixed: 0,
            fn_i64_to_str: 0,
            fn_parse_float: 0,
            fn_parse_int: 0,
            fn_pow_f64: 0,
            fn_exp_f64: 0,
            fn_ln_f64: 0,
            fn_sin_f64: 0,
            fn_cos_f64: 0,
            fn_arr_new: 0,
            fn_arr_grow: 0,
            fn_arr_slice: 0,
            fn_arr_concat: 0,
            fn_arr_reverse: 0,
            fn_url_encode: 0,
            fn_url_decode_raw: 0,
            fn_form_get_raw: 0,
            fn_form_append: 0,
            fn_json_escape_str: 0,
            fn_json_skip_ws: 0,
            fn_json_skip_val: 0,
            fn_json_unescape: 0,
            fn_json_query: 0,
            fn_json_set: 0,
            fn_write_stream: None,
            fn_http_fields_get: None,
            fn_http_req_path: None,
            fn_http_req_query_raw: None,
            fn_http_req_query_get: None,
            fn_http_req_header: None,
            fn_http_req_body_read: None,
            fn_http_req_body_all: None,
            fn_http_resp_set_status: None,
            fn_http_resp_set_header: None,
            fn_http_resp_flush: None,
            fn_http_resp_write: None,
            fn_http_resp_write_form_field: None,
            fn_http_fetch_close: None,
            fn_http_fetch_open: None,
            fn_http_fetch_header: None,
            fn_http_fetch_read: None,
            fn_http_fetch_read_all: None,
            fn_http_fetch_all: None,
            fn_ws_connect: None,
            fn_ws_recv: None,
            user_fn_base: 0,
            fn_entry_run: 0,
            fn_http_init: None,
            fn_http_handle: None,
            closure_table_slots: HashMap::new(),
            closure_table_funcs: Vec::new(),
            heap_ptr_global: 0,
            user_global_base: 1,
            extra_globals_count: 0,
            http_init_done_global: None,
            http_capture_active_global: None,
            http_capture_str_global: None,
            http_req_handle_global: None,
            http_req_method_global: None,
            http_req_path_query_global: None,
            http_req_body_handle_global: None,
            http_req_stream_handle_global: None,
            http_req_body_eof_global: None,
            http_req_body_cache_global: None,
            http_resp_outparam_global: None,
            http_resp_status_global: None,
            http_resp_headers_global: None,
            http_resp_sent_global: None,
            http_resp_body_global: None,
            http_resp_stream_global: None,
            http_resp_form_started_global: None,
            http_client_status_global: None,
            http_client_resp_global: None,
            http_client_body_global: None,
            http_client_stream_global: None,
            http_client_eof_global: None,
            http_client_body_cache_global: None,
            ws_last_ok_global: None,
            str_hdr_ct: 0,
            str_ct_text: 0,
            str_ct_json: 0,
            str_ct_html: 0,
            str_ct_form: 0,
            str_slash: 0,
            str_eq: 0,
            str_amp: 0,
            str_comma_space: 0,
            str_http_prefix: 0,
            str_https_prefix: 0,
            str_ws_prefix: 0,
            str_ws_connect_path: 0,
            str_ws_message_path: 0,
            str_ws_disconnect_path: 0,
            str_hdr_ws_conn_id: 0,
            str_hdr_ws_path: 0,
            str_hdr_ws_opcode: 0,
            str_qp_ws_conn_id: 0,
            str_qp_ws_path: 0,
            str_qp_ws_opcode: 0,
            str_http_methods: [0; 9],
            str_empty: 0,
            str_space: 0,
            str_newline: 0,
            str_true: 0,
            str_false: 0,
            str_null: 0,
            str_undefined: 0,
            str_nan: 0,
            str_inf: 0,
            str_neg_inf: 0,
            str_zero: 0,
            str_lbracket: 0,
            str_rbracket: 0,
            str_lbrace: 0,
            str_rbrace: 0,
            str_comma: 0,
            str_colon: 0,
            str_quote: 0,
        };
        ctx.str_empty = ctx.intern_string("");
        ctx.str_space = ctx.intern_string(" ");
        ctx.str_newline = ctx.intern_string("\n");
        ctx.str_true = ctx.intern_string("true");
        ctx.str_false = ctx.intern_string("false");
        ctx.str_null = ctx.intern_string("null");
        ctx.str_undefined = ctx.intern_string("undefined");
        ctx.str_nan = ctx.intern_string("NaN");
        ctx.str_inf = ctx.intern_string("Infinity");
        ctx.str_neg_inf = ctx.intern_string("-Infinity");
        ctx.str_zero = ctx.intern_string("0");
        ctx.str_lbracket = ctx.intern_string("[");
        ctx.str_rbracket = ctx.intern_string("]");
        ctx.str_lbrace = ctx.intern_string("{");
        ctx.str_rbrace = ctx.intern_string("}");
        ctx.str_comma = ctx.intern_string(",");
        ctx.str_colon = ctx.intern_string(":");
        ctx.str_quote = ctx.intern_string("\"");
        ctx.str_eq = ctx.intern_string("=");
        ctx.str_amp = ctx.intern_string("&");
        ctx.str_comma_space = ctx.intern_string(", ");
        if ctx.http_handler.is_some() || program.wasi_usage.http_client {
            ctx.str_hdr_ct = ctx.intern_string("content-type");
            ctx.str_ct_text = ctx.intern_string("text/plain; charset=utf-8");
            ctx.str_ct_json = ctx.intern_string("application/json; charset=utf-8");
            ctx.str_ct_html = ctx.intern_string("text/html; charset=utf-8");
            ctx.str_ct_form = ctx.intern_string("application/x-www-form-urlencoded; charset=utf-8");
            ctx.str_slash = ctx.intern_string("/");
            ctx.str_http_prefix = ctx.intern_string("http://");
            ctx.str_https_prefix = ctx.intern_string("https://");
            ctx.str_ws_prefix = ctx.intern_string("/_solid/ws/");
            ctx.str_ws_connect_path = ctx.intern_string("/_solid/ws/connect");
            ctx.str_ws_message_path = ctx.intern_string("/_solid/ws/message");
            ctx.str_ws_disconnect_path = ctx.intern_string("/_solid/ws/disconnect");
            ctx.str_hdr_ws_conn_id = ctx.intern_string("x-solid-ws-connection-id");
            ctx.str_hdr_ws_path = ctx.intern_string("x-solid-ws-path");
            ctx.str_hdr_ws_opcode = ctx.intern_string("x-solid-ws-opcode");
            ctx.str_qp_ws_conn_id = ctx.intern_string("connection_id");
            ctx.str_qp_ws_path = ctx.intern_string("path");
            ctx.str_qp_ws_opcode = ctx.intern_string("opcode");
            let method_names = [
                "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
            ];
            for (i, m) in method_names.iter().enumerate() {
                ctx.str_http_methods[i] = ctx.intern_string(m);
            }
        }
        ctx
    }

    fn intern_string(&mut self, s: &str) -> u32 {
        if let Some(&ptr) = self.strings.get(s) {
            return ptr;
        }
        // Align to 4 bytes
        while self.data_buf.len() % 4 != 0 {
            self.data_buf.push(0);
        }
        let ptr = self.data_base + self.data_buf.len() as u32;
        let bytes = s.as_bytes();
        self.data_buf
            .extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        self.data_buf.extend_from_slice(bytes);
        self.strings.insert(s.to_string(), ptr);
        ptr
    }

    fn intern_type(&mut self, params: Vec<ValType>, results: Vec<ValType>) -> u32 {
        let key = (params.clone(), results.clone());
        if let Some(&idx) = self.type_map.get(&key) {
            return idx;
        }
        let idx = self.types.len() as u32;
        self.types.push((params, results));
        self.type_map.insert(key, idx);
        idx
    }

    fn add_import(
        &mut self,
        module: &str,
        name: &str,
        params: Vec<ValType>,
        results: Vec<ValType>,
    ) -> u32 {
        let type_idx = self.intern_type(params, results);
        let fn_idx = self.imports.len() as u32;
        self.imports.push(ImportEntry {
            module: module.to_string(),
            name: name.to_string(),
            type_idx,
        });
        fn_idx
    }

    fn compile(&mut self) -> CompilerResult<Vec<u8>> {
        // 1. Register WASI Preview 2 imports strictly based on `program.wasi_usage`.
        let wasi = &self.program.wasi_usage;
        let http_spec = self.http_handler;
        let has_http_in = http_spec.is_some();
        let has_http_out = wasi.http_client;
        let has_any_http = has_http_in || has_http_out;
        let has_ws_out = wasi.ws_client;

        if wasi.stdout || wasi.stderr || has_any_http {
            self.wasi_write_flush = Some(self.add_import(
                "wasi:io/streams@0.2.0",
                "[method]output-stream.blocking-write-and-flush",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_drop_stream = Some(self.add_import(
                "wasi:io/streams@0.2.0",
                "[resource-drop]output-stream",
                vec![ValType::I32],
                vec![],
            ));
        }
        if has_any_http {
            self.wasi_in_blocking_read = Some(self.add_import(
                "wasi:io/streams@0.2.0",
                "[method]input-stream.blocking-read",
                vec![ValType::I32, ValType::I64, ValType::I32],
                vec![],
            ));
            self.wasi_drop_in_stream = Some(self.add_import(
                "wasi:io/streams@0.2.0",
                "[resource-drop]input-stream",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_drop_io_error = Some(self.add_import(
                "wasi:io/error@0.2.0",
                "[resource-drop]error",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_fields_new = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[constructor]fields",
                vec![],
                vec![ValType::I32],
            ));
            self.wasi_http_fields_append = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]fields.append",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![],
            ));
            self.wasi_http_fields_get = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]fields.get",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_drop_fields = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]fields",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_outgoing_body_write = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-body.write",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_outgoing_body_finish = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[static]outgoing-body.finish",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_incoming_body_stream = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-body.stream",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_drop_incoming_body = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]incoming-body",
                vec![ValType::I32],
                vec![],
            ));
        }
        if has_http_in {
            self.wasi_http_fields_set = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]fields.set",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![],
            ));
            self.wasi_http_fields_has = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]fields.has",
                vec![ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_resp_new = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[constructor]outgoing-response",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_resp_set_status = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-response.set-status-code",
                vec![ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_resp_body = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-response.body",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_response_outparam_set = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[static]response-outparam.set",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I64,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![],
            ));
            self.wasi_http_drop_incoming_req = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]incoming-request",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_req_path = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-request.path-with-query",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_req_method = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-request.method",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_req_headers = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-request.headers",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_req_consume = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-request.consume",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
        }
        if has_http_out {
            self.wasi_poll_block = Some(self.add_import(
                "wasi:io/poll@0.2.0",
                "[method]pollable.block",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_drop_pollable = Some(self.add_import(
                "wasi:io/poll@0.2.0",
                "[resource-drop]pollable",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_outgoing_req_new = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[constructor]outgoing-request",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_req_set_method = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-request.set-method",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_req_set_scheme = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-request.set-scheme",
                vec![
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                    ValType::I32,
                ],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_req_set_authority = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-request.set-authority",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_req_set_path = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-request.set-path-with-query",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_outgoing_req_body = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]outgoing-request.body",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_drop_outgoing_req = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]outgoing-request",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_outgoing_handle = Some(self.add_import(
                "wasi:http/outgoing-handler@0.2.0",
                "handle",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_future_subscribe = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]future-incoming-response.subscribe",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_future_get = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]future-incoming-response.get",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_drop_future = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]future-incoming-response",
                vec![ValType::I32],
                vec![],
            ));
            self.wasi_http_incoming_resp_status = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-response.status",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_incoming_resp_headers = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-response.headers",
                vec![ValType::I32],
                vec![ValType::I32],
            ));
            self.wasi_http_incoming_resp_consume = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[method]incoming-response.consume",
                vec![ValType::I32, ValType::I32],
                vec![],
            ));
            self.wasi_http_drop_incoming_resp = Some(self.add_import(
                "wasi:http/types@0.2.0",
                "[resource-drop]incoming-response",
                vec![ValType::I32],
                vec![],
            ));
        }
        if has_ws_out {
            self.solid_ws_connect = Some(self.add_import(
                "solid:net/websocket@0.1.0",
                "connect",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.solid_ws_send = Some(self.add_import(
                "solid:net/websocket@0.1.0",
                "send",
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            self.solid_ws_recv = Some(self.add_import(
                "solid:net/websocket@0.1.0",
                "recv",
                vec![ValType::I32, ValType::I32, ValType::I32],
                vec![],
            ));
            self.solid_ws_close = Some(self.add_import(
                "solid:net/websocket@0.1.0",
                "close",
                vec![ValType::I32],
                vec![],
            ));
        }
        if wasi.stdout {
            self.wasi_get_stdout = Some(self.add_import(
                "wasi:cli/stdout@0.2.0",
                "get-stdout",
                vec![],
                vec![ValType::I32],
            ));
        }
        if wasi.stderr {
            self.wasi_get_stderr = Some(self.add_import(
                "wasi:cli/stderr@0.2.0",
                "get-stderr",
                vec![],
                vec![ValType::I32],
            ));
        }
        if wasi.exit {
            self.wasi_exit = Some(self.add_import(
                "wasi:cli/exit@0.2.0",
                "exit",
                vec![ValType::I32],
                vec![],
            ));
        }
        if wasi.args {
            self.wasi_get_args = Some(self.add_import(
                "wasi:cli/environment@0.2.0",
                "get-arguments",
                vec![ValType::I32],
                vec![],
            ));
        }
        if wasi.env {
            self.wasi_get_env = Some(self.add_import(
                "wasi:cli/environment@0.2.0",
                "get-environment",
                vec![ValType::I32],
                vec![],
            ));
        }

        // 2. Assign indices to builtin helper functions.
        let mut next_fn = self.imports.len() as u32;
        let mut alloc_fn = || {
            let id = next_fn;
            next_fn += 1;
            id
        };

        self.fn_alloc = alloc_fn();
        self.fn_cabi_realloc = alloc_fn();
        self.fn_str_concat = alloc_fn();
        self.fn_str_eq = alloc_fn();
        self.fn_str_cmp = alloc_fn();
        self.fn_str_slice = alloc_fn();
        self.fn_str_index_of = alloc_fn();
        self.fn_str_starts_ends = alloc_fn();
        self.fn_str_transform = alloc_fn();
        self.fn_str_repeat = alloc_fn();
        self.fn_str_replace = alloc_fn();
        self.fn_str_split = alloc_fn();
        self.fn_str_from_char_code = alloc_fn();
        self.fn_f64_to_str = alloc_fn();
        self.fn_f64_to_fixed = alloc_fn();
        self.fn_i64_to_str = alloc_fn();
        self.fn_parse_float = alloc_fn();
        self.fn_parse_int = alloc_fn();
        self.fn_exp_f64 = alloc_fn();
        self.fn_ln_f64 = alloc_fn();
        self.fn_pow_f64 = alloc_fn();
        self.fn_sin_f64 = alloc_fn();
        self.fn_cos_f64 = alloc_fn();
        self.fn_arr_new = alloc_fn();
        self.fn_arr_grow = alloc_fn();
        self.fn_arr_slice = alloc_fn();
        self.fn_arr_concat = alloc_fn();
        self.fn_arr_reverse = alloc_fn();
        self.fn_url_encode = alloc_fn();
        self.fn_url_decode_raw = alloc_fn();
        self.fn_form_get_raw = alloc_fn();
        self.fn_form_append = alloc_fn();
        self.fn_json_escape_str = alloc_fn();
        self.fn_json_skip_ws = alloc_fn();
        self.fn_json_skip_val = alloc_fn();
        self.fn_json_unescape = alloc_fn();
        self.fn_json_query = alloc_fn();
        self.fn_json_set = alloc_fn();
        if wasi.stdout || wasi.stderr || has_any_http {
            self.fn_write_stream = Some(alloc_fn());
        }
        if has_any_http {
            self.fn_http_fields_get = Some(alloc_fn());
        }
        if has_http_in {
            self.fn_http_req_path = Some(alloc_fn());
            self.fn_http_req_query_raw = Some(alloc_fn());
            self.fn_http_req_query_get = Some(alloc_fn());
            self.fn_http_req_header = Some(alloc_fn());
            self.fn_http_req_body_read = Some(alloc_fn());
            self.fn_http_req_body_all = Some(alloc_fn());
            self.fn_http_resp_set_status = Some(alloc_fn());
            self.fn_http_resp_set_header = Some(alloc_fn());
            self.fn_http_resp_flush = Some(alloc_fn());
            self.fn_http_resp_write = Some(alloc_fn());
            self.fn_http_resp_write_form_field = Some(alloc_fn());
        }
        if has_http_out {
            self.fn_http_fetch_close = Some(alloc_fn());
            self.fn_http_fetch_open = Some(alloc_fn());
            self.fn_http_fetch_header = Some(alloc_fn());
            self.fn_http_fetch_read = Some(alloc_fn());
            self.fn_http_fetch_read_all = Some(alloc_fn());
            self.fn_http_fetch_all = Some(alloc_fn());
        }
        if has_ws_out {
            self.fn_ws_connect = Some(alloc_fn());
            self.fn_ws_recv = Some(alloc_fn());
        }

        // Assign internal runtime globals after user globals so user global indices never shift.
        let base_g = self.user_global_base + self.program.globals.len() as u32;
        let mut next_g = base_g;
        let mut alloc_g = || {
            let id = next_g;
            next_g += 1;
            id
        };
        if has_http_in {
            self.http_init_done_global = Some(alloc_g());
            self.http_capture_active_global = Some(alloc_g());
            self.http_capture_str_global = Some(alloc_g());
            self.http_req_handle_global = Some(alloc_g());
            self.http_req_method_global = Some(alloc_g());
            self.http_req_path_query_global = Some(alloc_g());
            self.http_req_body_handle_global = Some(alloc_g());
            self.http_req_stream_handle_global = Some(alloc_g());
            self.http_req_body_eof_global = Some(alloc_g());
            self.http_req_body_cache_global = Some(alloc_g());
            self.http_resp_outparam_global = Some(alloc_g());
            self.http_resp_status_global = Some(alloc_g());
            self.http_resp_headers_global = Some(alloc_g());
            self.http_resp_sent_global = Some(alloc_g());
            self.http_resp_body_global = Some(alloc_g());
            self.http_resp_stream_global = Some(alloc_g());
            self.http_resp_form_started_global = Some(alloc_g());
        }
        if has_http_out {
            self.http_client_status_global = Some(alloc_g());
            self.http_client_resp_global = Some(alloc_g());
            self.http_client_body_global = Some(alloc_g());
            self.http_client_stream_global = Some(alloc_g());
            self.http_client_eof_global = Some(alloc_g());
            self.http_client_body_cache_global = Some(alloc_g());
        }
        if has_ws_out {
            self.ws_last_ok_global = Some(alloc_g());
        }
        self.extra_globals_count = next_g - base_g;

        // 3. Assign indices to user functions and closure table slots.
        self.user_fn_base = next_fn;
        for f in &self.program.functions {
            let wasm_idx = next_fn;
            next_fn += 1;
            if f.is_closure {
                let slot = self.closure_table_funcs.len() as u32;
                self.closure_table_slots.insert(f.id, slot);
                self.closure_table_funcs.push(wasm_idx);
            }
        }
        if http_spec.is_some() {
            self.fn_http_init = Some(next_fn);
            next_fn += 1;
            self.fn_http_handle = Some(next_fn);
            next_fn += 1;
        } else {
            self.fn_entry_run = next_fn;
            next_fn += 1;
        }
        let _ = next_fn;

        // 4. Register function signatures and compile all bodies!
        let mut func_type_indices: Vec<u32> = Vec::new();
        let mut bodies: Vec<Function> = Vec::new();

        // Builtins
        self.emit_builtins(&mut func_type_indices, &mut bodies);

        // User functions
        for f in &self.program.functions {
            let params: Vec<ValType> = f.params.iter().map(|(_, t)| t.wasm_storage_type()).collect();
            let results: Vec<ValType> = f.ret.wasm_val_type().into_iter().collect();
            let tidx = self.intern_type(params, results);
            func_type_indices.push(tidx);
            let body = self.compile_user_function(f)?;
            bodies.push(body);
        }

        if let Some(http) = http_spec {
            let init_tidx = self.intern_type(vec![], vec![]);
            func_type_indices.push(init_tidx);
            let init_body = self.compile_http_init()?;
            bodies.push(init_body);

            let handle_tidx = self.intern_type(vec![ValType::I32, ValType::I32], vec![]);
            func_type_indices.push(handle_tidx);
            let handle_body = self.compile_http_handle_v2(http);
            bodies.push(handle_body);
        } else {
            // Entrypoint: `wasi:cli/run@0.2.0#run` () -> i32
            let entry_tidx = self.intern_type(vec![], vec![ValType::I32]);
            func_type_indices.push(entry_tidx);
            let entry_body = self.compile_entry_run()?;
            bodies.push(entry_body);
        }

        // 5. Assemble Wasm module sections in exact spec order!
        let mut module = Module::new();

        // Type section
        let mut type_sec = TypeSection::new();
        for (params, results) in &self.types {
            type_sec.ty().function(params.clone(), results.clone());
        }
        module.section(&type_sec);

        // Import section
        if !self.imports.is_empty() {
            let mut imp_sec = ImportSection::new();
            for imp in &self.imports {
                imp_sec.import(&imp.module, &imp.name, EntityType::Function(imp.type_idx));
            }
            module.section(&imp_sec);
        }

        // Function section
        let mut fn_sec = FunctionSection::new();
        for tidx in &func_type_indices {
            fn_sec.function(*tidx);
        }
        module.section(&fn_sec);

        // Table section (for closures / indirect calls)
        if !self.closure_table_funcs.is_empty() {
            let mut tbl_sec = TableSection::new();
            tbl_sec.table(TableType {
                element_type: RefType::FUNCREF,
                minimum: self.closure_table_funcs.len() as u64,
                maximum: Some(self.closure_table_funcs.len() as u64),
                table64: false,
                shared: false,
            });
            module.section(&tbl_sec);
        }

        // Memory section (2 initial pages = 128 KiB, growable)
        let static_end = align_up(self.data_base + self.data_buf.len() as u32 + 64, 8).max(256);
        let init_pages = ((static_end as u64) / 65536 + 2).max(2);
        let mut mem_sec = MemorySection::new();
        mem_sec.memory(MemoryType {
            minimum: init_pages,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&mem_sec);

        // Global section: global 0 = $__heap_ptr, 1.. = program globals
        let mut glob_sec = GlobalSection::new();
        glob_sec.global(
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            &ConstExpr::i32_const(static_end as i32),
        );
        for g in &self.program.globals {
            let vt = g.ty.wasm_storage_type();
            let init = match vt {
                ValType::F64 => ConstExpr::f64_const(0.0.into()),
                ValType::I64 => ConstExpr::i64_const(0),
                _ => ConstExpr::i32_const(0),
            };
            glob_sec.global(
                GlobalType {
                    val_type: vt,
                    mutable: true,
                    shared: false,
                },
                &init,
            );
        }
        for _ in 0..self.extra_globals_count {
            glob_sec.global(
                GlobalType {
                    val_type: ValType::I32,
                    mutable: true,
                    shared: false,
                },
                &ConstExpr::i32_const(0),
            );
        }
        module.section(&glob_sec);

        // Export section
        let mut exp_sec = ExportSection::new();
        exp_sec.export("memory", ExportKind::Memory, 0);
        exp_sec.export("cabi_realloc", ExportKind::Func, self.fn_cabi_realloc);
        if let Some(fn_http) = self.fn_http_handle {
            exp_sec.export("wasi:http/incoming-handler@0.2.0#handle", ExportKind::Func, fn_http);
        } else {
            exp_sec.export("wasi:cli/run@0.2.0#run", ExportKind::Func, self.fn_entry_run);

            let mut exported_names = HashSet::new();
            for exp in &self.program.exports {
                if !is_wit_exportable_sig(&exp.sig) {
                    continue;
                }
                let Some(wit_name) = to_wit_kebab(&exp.name) else {
                    continue;
                };
                if exported_names.insert(wit_name.clone()) {
                    exp_sec.export(
                        &wit_name,
                        ExportKind::Func,
                        self.user_fn_base + exp.func_id as u32,
                    );
                }
            }
        }
        module.section(&exp_sec);

        // Element section (populate closure table)
        if !self.closure_table_funcs.is_empty() {
            let mut elem_sec = ElementSection::new();
            elem_sec.active(
                Some(0),
                &ConstExpr::i32_const(0),
                Elements::Functions(std::borrow::Cow::Borrowed(&self.closure_table_funcs)),
            );
            module.section(&elem_sec);
        }

        // Code section
        let mut code_sec = CodeSection::new();
        for f in bodies {
            code_sec.function(&f);
        }
        module.section(&code_sec);

        // Data section (static interned string pool)
        if !self.data_buf.is_empty() {
            let mut data_sec = DataSection::new();
            data_sec.active(
                0,
                &ConstExpr::i32_const(self.data_base as i32),
                self.data_buf.iter().copied(),
            );
            module.section(&data_sec);
        }

        let wasm_bytes = module.finish();
        wasmparser::Validator::new()
            .validate_all(&wasm_bytes)
            .map_err(|e| CompilerError::Codegen(format!("generated core Wasm failed validation: {e}")))?;
        Ok(wasm_bytes)
    }

    fn emit_builtins(&mut self, sigs: &mut Vec<u32>, bodies: &mut Vec<Function>) {
        // 1. $__alloc(size: i32) -> i32
        sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_alloc());

        // 2. cabi_realloc(old_ptr, old_size, align, new_size) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_cabi_realloc());

        // 3. $__str_concat(a, b) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_str_concat());

        // 4. $__str_eq(a, b) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_str_eq());

        // 5. $__str_cmp(a, b) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_str_cmp());

        // 6. $__str_slice(s, start_f, end_f, has_end) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::F64, ValType::F64, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_str_slice());

        // 7. $__str_index_of(s, needle) -> f64
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::F64]));
        bodies.push(self.build_fn_str_index_of());

        // 8. $__str_starts_ends(s, needle, is_ends) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_str_starts_ends());

        // 9. $__str_transform(s, op) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_str_transform());

        // 10. $__str_repeat(s, count_f) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::F64], vec![ValType::I32]));
        bodies.push(self.build_fn_str_repeat());

        // 11. $__str_replace(s, from, to, all) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_str_replace());

        // 12. $__str_split(s, sep) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_str_split());

        // 13. $__str_from_char_code(code_f) -> i32
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::I32]));
        bodies.push(self.build_fn_str_from_char_code());

        // 14. $__f64_to_str(x) -> i32
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::I32]));
        bodies.push(self.build_fn_f64_to_str());

        // 15. $__f64_to_fixed(x, digits) -> i32
        sigs.push(self.intern_type(vec![ValType::F64, ValType::F64], vec![ValType::I32]));
        bodies.push(self.build_fn_f64_to_fixed());

        // 16. $__i64_to_str(x) -> i32
        sigs.push(self.intern_type(vec![ValType::I64], vec![ValType::I32]));
        bodies.push(self.build_fn_i64_to_str());

        // 17. $__parse_float(s) -> f64
        sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::F64]));
        bodies.push(self.build_fn_parse_float());

        // 18. $__parse_int(s, radix) -> f64
        sigs.push(self.intern_type(vec![ValType::I32, ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_parse_int());

        // 19. $__exp_f64(x) -> f64
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_exp_f64());

        // 20. $__ln_f64(x) -> f64
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_ln_f64());

        // 21. $__pow_f64(base, exp) -> f64
        sigs.push(self.intern_type(vec![ValType::F64, ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_pow_f64());

        // 22. $__sin_f64(x) -> f64
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_sin_f64());

        // 23. $__cos_f64(x) -> f64
        sigs.push(self.intern_type(vec![ValType::F64], vec![ValType::F64]));
        bodies.push(self.build_fn_cos_f64());

        // 24. $__arr_new(len, cap, elem_size) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_arr_new());

        // 25. $__arr_grow(arr, elem_size) -> ()
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![]));
        bodies.push(self.build_fn_arr_grow());

        // 26. $__arr_slice(arr, start_f, end_f, has_end, elem_size) -> i32
        sigs.push(self.intern_type(
            vec![
                ValType::I32,
                ValType::F64,
                ValType::F64,
                ValType::I32,
                ValType::I32,
            ],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_arr_slice());

        // 27. $__arr_concat(a, b, elem_size) -> i32
        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_arr_concat());

        // 28. $__arr_reverse(arr, elem_size) -> i32
        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_arr_reverse());

        // 29-38. Universal URL / Form / RFC-8259 JSON Pure-Wasm Builtins
        sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_url_encode());

        sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_url_decode_raw());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_form_get_raw());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_form_append());

        sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
        bodies.push(self.build_fn_json_escape_str());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_json_skip_ws());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_json_skip_val());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_json_unescape());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_json_query());

        sigs.push(self.intern_type(
            vec![ValType::I32, ValType::I32, ValType::I32],
            vec![ValType::I32],
        ));
        bodies.push(self.build_fn_json_set());

        // Optional $__write_stream(stream_handle, str_ptr) -> ()
        if self.fn_write_stream.is_some() {
            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![]));
            bodies.push(self.build_fn_write_stream());
        }
        // Optional $__http_fields_get(fields, name_str) -> i32
        if self.fn_http_fields_get.is_some() {
            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_fields_get());
        }
        // Optional Inbound HTTP helpers
        if self.fn_http_req_path.is_some() {
            sigs.push(self.intern_type(vec![], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_path());

            sigs.push(self.intern_type(vec![], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_query_raw());

            sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_query_get());

            sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_header());

            sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_body_read());

            sigs.push(self.intern_type(vec![], vec![ValType::I32]));
            bodies.push(self.build_fn_http_req_body_all());

            sigs.push(self.intern_type(vec![ValType::I32], vec![]));
            bodies.push(self.build_fn_http_resp_set_status());

            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32, ValType::I32], vec![]));
            bodies.push(self.build_fn_http_resp_set_header());

            sigs.push(self.intern_type(vec![ValType::I32], vec![]));
            bodies.push(self.build_fn_http_resp_flush());

            sigs.push(self.intern_type(vec![ValType::I32], vec![]));
            bodies.push(self.build_fn_http_resp_write());

            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![]));
            bodies.push(self.build_fn_http_resp_write_form_field());
        }
        // Optional Outbound HTTP client helpers
        if self.fn_http_fetch_close.is_some() {
            sigs.push(self.intern_type(vec![], vec![]));
            bodies.push(self.build_fn_http_fetch_close());

            sigs.push(self.intern_type(
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            bodies.push(self.build_fn_http_fetch_open());

            sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_fetch_header());

            sigs.push(self.intern_type(vec![ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_http_fetch_read());

            sigs.push(self.intern_type(vec![], vec![ValType::I32]));
            bodies.push(self.build_fn_http_fetch_read_all());

            sigs.push(self.intern_type(
                vec![ValType::I32, ValType::I32, ValType::I32, ValType::I32],
                vec![ValType::I32],
            ));
            bodies.push(self.build_fn_http_fetch_all());
        }
        // Optional Outbound WebSocket client helpers
        if self.fn_ws_connect.is_some() {
            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_ws_connect());

            sigs.push(self.intern_type(vec![ValType::I32, ValType::I32], vec![ValType::I32]));
            bodies.push(self.build_fn_ws_recv());
        }
    }

    // =========================================================================
    // Compact Builtin Wasm Runtime Functions
    // =========================================================================

    fn build_fn_alloc(&self) -> Function {
        // param 0: size (i32)
        // locals: 1: aligned, 2: ptr, 3: new_end, 4: cur_bytes, 5: needed
        let mut f = Function::new([(5, ValType::I32)]);

        // Guard against negative / oversized sizes that would overflow `(size + 7) & !7`.
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0x7FFF_FFE0u32 as i32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // aligned = max(8, (size + 7) & !7)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(7));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(-8));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::End);

        // ptr = $__heap_ptr; new_end = ptr + aligned
        f.instruction(&Instruction::GlobalGet(self.heap_ptr_global));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(3));

        // Guard against 32-bit unsigned wraparound: if new_end < ptr -> trap!
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // cur_bytes = memory.size * 65536
        f.instruction(&Instruction::MemorySize(0));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32Shl);
        f.instruction(&Instruction::LocalSet(4));

        // if new_end > cur_bytes { grow }
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        // needed = new_end - cur_bytes; guard against needed + 65535 overflow!
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0xFFFF_0000u32 as i32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(65535));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::MemoryGrow(0));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::GlobalSet(self.heap_ptr_global));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_cabi_realloc(&self) -> Function {
        // params: 0=old_ptr, 1=old_size, 2=align, 3=new_size
        // locals: 4=new_ptr, 5=copy_len, 6=i, 7=mask, 8=hp, 9=aligned_hp
        let mut f = Function::new([(6, ValType::I32)]);

        // Validate align: must be non-zero power of two and <= 0x1000_0000
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(7)); // mask = align - 1
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // If align > 8, align $__heap_ptr up to `align` with overflow check before calling $__alloc
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(self.heap_ptr_global));
        f.instruction(&Instruction::LocalTee(8));
        f.instruction(&Instruction::LocalGet(7)); // mask
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(9));
        // Wrap check: (hp + mask) < hp -> trap!
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);
        // aligned_hp = (hp + mask) & !mask
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::I32Xor);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::GlobalSet(self.heap_ptr_global));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::If(BlockType::Empty));
        // copy_len = min(old_size, new_size)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::Select);
        f.instruction(&Instruction::LocalSet(5));

        emit_memcpy(&mut f, 4, 0, 5, 6);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_concat(&self) -> Function {
        // params: 0=a, 1=b
        // locals: 2=la, 3=lb, 4=out, 5=i, 6=total_len, 7=alloc_size
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));

        // total_len = la + lb; trap on 32-bit unsigned overflow
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // alloc_size = total_len + 4; trap on 32-bit unsigned overflow
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // out = alloc(4 + la + lb)
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(4));

        // store len = total_len
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        // copy a bytes into out+4
        emit_memcpy_offset(&mut f, 4, 4, 0, 4, 2, 5);
        // copy b bytes into out+4+la
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_eq(&self) -> Function {
        // params: 0=a, 1=b -> i32 (0/1)
        // locals: 2=la, 3=i
        let mut f = Function::new([(2, ValType::I32)]);
        // same pointer
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        // null check
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        // compare lengths
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        // byte loop
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_cmp(&self) -> Function {
        // params: 0=a, 1=b -> i32 (-1, 0, 1)
        // locals: 2=la, 3=lb, 4=minl, 5=i, 6=ba, 7=bb
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::Select);
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_slice(&self) -> Function {
        // params: 0=s, 1=start_f(f64), 2=end_f(f64), 3=has_end(i32) -> i32
        // locals: 4=len, 5=st, 6=en, 7=nlen, 8=out, 9=i
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(4));

        // st = trunc(start_f); if st < 0 { st = max(0, len + st) }; if st > len { st = len }
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);

        // en = has_end ? trunc(end_f) : len
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);

        // if en <= st return empty
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(8));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        // copy nlen bytes from s + 4 + st to out + 4
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_index_of(&self) -> Function {
        // params: 0=s, 1=needle -> f64
        // locals: 2=ls, 3=ln, 4=i, 5=j, 6=matched
        let mut f = Function::new([(5, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const((-1.0).into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // for i = 0 ..= ls - ln
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::F64Const((-1.0).into()));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_starts_ends(&self) -> Function {
        // params: 0=s, 1=needle, 2=is_ends -> i32
        // locals: 3=ls, 4=ln, 5=off, 6=i
        let mut f = Function::new([(4, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // off = is_ends ? (ls - ln) : 0
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_transform(&self) -> Function {
        // params: 0=s, 1=op (0=trim, 1=upper, 2=lower) -> i32
        // locals: 2=len, 3=st, 4=en, 5=out, 6=i, 7=ch
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));

        // op == 0 (trim)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(4));
        // trim left
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // trim right
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // slice
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // upper (1) / lower (2)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalSet(7));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        // a..=z -> -32
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(97));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(122));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        // A..=Z -> +32
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(65));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(90));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_repeat(&self) -> Function {
        // params: 0=s, 1=count_f(f64) -> i32
        // locals: 2=cnt, 3=res
        let mut f = Function::new([(2, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_replace(&self) -> Function {
        // params: 0=s, 1=from, 2=to, 3=all -> i32
        // locals: 4=cur, 5=out, 6=idx, 7=from_len, 8=prefix
        let mut f = Function::new([(5, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_str_index_of));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));

        // prefix = slice(cur, 0, idx)
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::LocalSet(8));

        // out = concat(concat(out, prefix), to)
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(5));

        // cur = slice(cur, idx + from_len, end)
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::LocalSet(4));

        // if !all break
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_split(&self) -> Function {
        // params: 0=s, 1=sep -> i32 (Array<string>)
        // locals: 2=arr, 3=cur, 4=sep_len, 5=idx, 6=part, 7=alen, 8=acap, 9=adata
        let mut f = Function::new([(8, ValType::I32)]);
        // arr = arr_new(0, 4, 4)
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::Call(self.fn_arr_new));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(4));

        // Helper inline push macro-like sequence: pushes local 6 into arr (local 2)
        let emit_push_part = |f: &mut Function| {
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I32Load(mem(0, 2)));
            f.instruction(&Instruction::LocalTee(7));
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I32Load(mem(4, 2)));
            f.instruction(&Instruction::I32GeU);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I32Const(4));
            f.instruction(&Instruction::Call(self.fn_arr_grow));
            f.instruction(&Instruction::End);
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I32Load(mem(8, 2)));
            f.instruction(&Instruction::LocalGet(7));
            f.instruction(&Instruction::I32Const(2));
            f.instruction(&Instruction::I32Shl);
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::LocalGet(6));
            f.instruction(&Instruction::I32Store(mem(0, 2)));
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::LocalGet(7));
            f.instruction(&Instruction::I32Const(1));
            f.instruction(&Instruction::I32Add);
            f.instruction(&Instruction::I32Store(mem(0, 2)));
        };

        // Special case sep == "": split into 1-byte chars
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::LocalSet(6));
        emit_push_part(&mut f);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Normal separator loop
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_str_index_of));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::LocalSet(6));
        emit_push_part(&mut f);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_str_slice));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Push remainder
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalSet(6));
        emit_push_part(&mut f);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_str_from_char_code(&self) -> Function {
        // param 0: code (f64) -> i32
        // local 1: out
        let mut f = Function::new([(1, ValType::I32)]);
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_i64_to_str(&self) -> Function {
        // param 0: n (i64) -> i32
        // locals: 1: neg(i32), 2: tmp_buf(i32), 3: len(i32), 4: out(i32), 5: i(i32), 6: un(i64)
        let mut f = Function::new([(5, ValType::I32), (1, ValType::I64)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_zero as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::I64LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64Sub);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);

        // alloc 32 bytes scratch for reversed digits
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I64Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64RemU);
        f.instruction(&Instruction::I32WrapI64);
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64DivU);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // out = alloc(4 + len + neg)
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(45)); // '-'
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::End);

        // copy reversed digits
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_f64_to_str(&self) -> Function {
        // param 0: x (f64) -> i32
        // locals: 1: ax(f64), 2: frac(f64), 3: scaled(f64)
        // locals: 4: neg(i32), 5: int_str(i32), 6: frac_buf(i32), 7: flen(i32), 8: out(i32), 9: i(i32), 10: int_len(i32)
        // locals: 11: ipart(i64), 12: fpart(i64)
        let mut f = Function::new([(3, ValType::F64), (7, ValType::I32), (2, ValType::I64)]);

        // NaN: x != x
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_nan as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // +Infinity
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(f64::INFINITY.into()));
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_inf as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // -Infinity
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(f64::NEG_INFINITY.into()));
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_neg_inf as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Zero (handles -0 too -> "0")
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_zero as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Sign & abs
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::End);

        // Fast integer check: ax == trunc(ax) && ax < 9e18
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(9e18.into()));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64TruncSatF64S);
        f.instruction(&Instruction::Call(self.fn_i64_to_str));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Fractional number: ipart = trunc(ax), frac = ax - trunc(ax)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::I64TruncSatF64S);
        f.instruction(&Instruction::LocalSet(11));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::LocalSet(2));

        // Round fractional part to 10 decimal digits: fpart = nearest(frac * 1e10)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::F64Const(1e10.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Const(0.5.into()));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::F64Floor);
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::F64Const(1e10.into()));
        f.instruction(&Instruction::F64Ge);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I64Const(1));
        f.instruction(&Instruction::I64Add);
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I64TruncSatF64U);
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::End);

        // Format integer part (unsigned, we prepend '-' if neg)
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::Call(self.fn_i64_to_str));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(10));

        // Format 10 fractional digits into frac_buf (16 bytes), strip trailing zeros
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(9));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(12));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64RemU);
        f.instruction(&Instruction::I32WrapI64);
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(12));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64DivU);
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Strip trailing '0's from frac_buf
        f.instruction(&Instruction::I32Const(10));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // total_len = neg + int_len + (flen > 0 ? 1 + flen : 0)
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(9)); // reuse local 9 as total_len temporarily

        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        // Write '-' if neg
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(45));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::End);

        // Copy int_str digits
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // If flen > 0, write '.' and frac digits
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(46)); // '.'
        f.instruction(&Instruction::I32Store8(mem(4, 0)));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_f64_to_fixed(&self) -> Function {
        // params: 0=x(f64), 1=digits_f(f64) -> i32
        // locals: 2=d(i32), 3=neg(i32), 4=i(i32), 5=int_str(i32), 6=int_len(i32), 7=out(i32)
        // locals: 8=ax(f64), 9=scale(f64), 10=ipart(i64), 11=fpart(i64)
        let mut f = Function::new([(6, ValType::I32), (2, ValType::F64), (2, ValType::I64)]);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(12));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(12));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::End);

        // Handle sign
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::End);

        // scale = 10^d
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::F64Const(10.0.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // rounded = floor(ax * scale + 0.5)
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Const(0.5.into()));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::F64Floor);
        f.instruction(&Instruction::I64TruncSatF64U);
        f.instruction(&Instruction::LocalTee(11)); // total scaled int

        // ipart = total / scale_i64; fpart = total % scale_i64
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I64TruncSatF64U);
        f.instruction(&Instruction::I64DivU);
        f.instruction(&Instruction::LocalSet(10));

        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I64TruncSatF64U);
        f.instruction(&Instruction::I64RemU);
        f.instruction(&Instruction::LocalSet(11));

        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::Call(self.fn_i64_to_str));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(6));

        // total_len = neg + int_len + (d > 0 ? 1 + d : 0)
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(4));

        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(45));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::End);

        // copy int_str
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // if d > 0 write '.' and d digits right-to-left
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(46));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64RemU);
        f.instruction(&Instruction::I32WrapI64);
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I64Const(10));
        f.instruction(&Instruction::I64DivU);
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_parse_float(&self) -> Function {
        // param 0: s (i32) -> f64
        // locals: 1=len, 2=i, 3=neg, 4=ch, 5=has_digit
        // locals: 6=val(f64), 7=frac_div(f64)
        let mut f = Function::new([(5, ValType::I32), (2, ValType::F64)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(1));

        // Skip leading whitespace
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Optional sign
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::I32Const(45)); // '-'
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(43)); // '+'
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Integer digits
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(57));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64Const(10.0.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Fractional digits after '.'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Const(46)); // '.'
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::F64Const(0.1.into()));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(57));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::F64ConvertI32U);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::F64Const(0.1.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(f64::NAN.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Result(ValType::F64)));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_parse_int(&self) -> Function {
        // params: 0=s(i32), 1=radix_f(f64) -> f64
        // locals: 2=len, 3=i, 4=neg, 5=rad, 6=ch, 7=dig, 8=has_digit; 9=val(f64)
        let mut f = Function::new([(7, ValType::I32), (1, ValType::F64)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(10));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);

        // skip whitespace
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // sign
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(45));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(43));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // parse digits
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::LocalSet(7));
        // 0-9
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(57));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(48));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        // a-z
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(97));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(122));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(87));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        // A-Z
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(65));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(90));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(55));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(f64::NAN.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::If(BlockType::Result(ValType::F64)));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_exp_f64(&self) -> Function {
        // Range-reduced exp(x): x = k * ln(2) + r, exp(r) via 14-term Taylor, scale by 2^k
        // param 0: x (f64)
        // locals: 1=r(f64), 2=sum(f64), 3=term(f64), 4=scale(f64); 5=k(i32), 6=i(i32)
        let mut f = Function::new([(4, ValType::F64), (2, ValType::I32)]);
        // k = round(x / ln(2))
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(std::f64::consts::LOG2_E.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Nearest);
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalSet(5));

        // r = x - k * ln(2)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Const(std::f64::consts::LN_2.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::LocalSet(1));

        // Taylor sum
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Scale by 2^k via bit manipulation (or loop)
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Const(2.0.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Const(0.5.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_ln_f64(&self) -> Function {
        // ln(x) via range reduction into [0.75, 1.5] and atanh series: ln(m) = 2 * (y + y^3/3 + ...)
        // param 0: x (f64)
        // locals: 1=m(f64), 2=y(f64), 3=y2(f64), 4=term(f64), 5=sum(f64); 6=k(i32), 7=i(i32)
        let mut f = Function::new([(5, ValType::F64), (2, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Le);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(f64::NEG_INFINITY.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::F64Const(f64::NAN.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(1));
        // while m >= 1.5: m *= 0.5; k++
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(1.5.into()));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(0.5.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // while m < 0.75: m *= 2.0; k--
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(0.75.into()));
        f.instruction(&Instruction::F64Ge);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(2.0.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // y = (m - 1) / (m + 1)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(25));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // 2 * sum + k * ln(2)
        f.instruction(&Instruction::F64Const(2.0.into()));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Const(std::f64::consts::LN_2.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_pow_f64(&self) -> Function {
        // params: 0=base(f64), 1=exp(f64) -> f64
        // locals: 2=res(f64), 3=b(f64); 4=e(i32)
        let mut f = Function::new([(2, ValType::F64), (1, ValType::I32)]);
        // exp == 0 -> 1.0
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Const(0.0.into()));
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Fast integer exponent path
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Trunc);
        f.instruction(&Instruction::F64Eq);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Abs);
        f.instruction(&Instruction::F64Const(1000000.0.into()));
        f.instruction(&Instruction::F64Lt);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::F64Const(1.0.into()));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // General path: exp(exp * ln(base))
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Call(self.fn_ln_f64));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::Call(self.fn_exp_f64));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_sin_f64(&self) -> Function {
        // Range-reduced sin(x) into [-pi, pi] then 9-term Taylor series
        // param 0: x (f64); locals: 1=r, 2=r2, 3=term, 4=sum; 5=i(i32)
        let mut f = Function::new([(4, ValType::F64), (1, ValType::I32)]);
        // r = x - round(x / (2*pi)) * 2*pi
        let two_pi = std::f64::consts::TAU;
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(two_pi.into()));
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::F64Nearest);
        f.instruction(&Instruction::F64Const(two_pi.into()));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::F64Sub);
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(10));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::BrIf(1));
        // term = -term * r2 / ((2*i) * (2*i + 1))
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::F64Neg);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::F64Mul);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::F64ConvertI32S);
        f.instruction(&Instruction::F64Div);
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_cos_f64(&self) -> Function {
        // cos(x) = sin(x + pi/2)
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::F64Const(std::f64::consts::FRAC_PI_2.into()));
        f.instruction(&Instruction::F64Add);
        f.instruction(&Instruction::Call(self.fn_sin_f64));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_arr_new(&self) -> Function {
        // params: 0=len, 1=cap, 2=elem_size -> i32
        // locals: 3=hdr, 4=data
        let mut f = Function::new([(2, ValType::I32)]);
        // cap = max(cap, len, 4)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::LocalSet(1));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Store(mem(4, 2)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Store(mem(8, 2)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_arr_grow(&self) -> Function {
        // params: 0=arr, 1=elem_size
        // locals: 2=old_cap, 3=new_cap, 4=old_data, 5=new_data, 6=bytes, 7=i
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(5));

        // bytes = len * elem_size
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalSet(6));

        emit_memcpy(&mut f, 5, 4, 6, 7);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Store(mem(4, 2)));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store(mem(8, 2)));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_arr_slice(&self) -> Function {
        // params: 0=arr, 1=start_f(f64), 2=end_f(f64), 3=has_end(i32), 4=elem_size(i32) -> i32
        // locals: 5=len, 6=st, 7=en, 8=nlen, 9=out, 10=src_bytes, 11=dst_data, 12=nbytes, 13=i
        let mut f = Function::new([(9, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32TruncSatF64S);
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.fn_arr_new));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(8));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.fn_arr_new));
        f.instruction(&Instruction::LocalSet(9));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(10));

        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(11));

        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalSet(12));

        emit_memcpy(&mut f, 11, 10, 12, 13);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_arr_concat(&self) -> Function {
        // params: 0=a, 1=b, 2=elem_size -> i32
        // locals: 3=la, 4=lb, 5=out, 6=dst, 7=src, 8=bytes, 9=i
        let mut f = Function::new([(7, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_arr_new));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalSet(8));
        emit_memcpy(&mut f, 6, 7, 8, 9);

        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalSet(8));
        emit_memcpy(&mut f, 6, 7, 8, 9);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_arr_reverse(&self) -> Function {
        // params: 0=arr, 1=elem_size -> arr
        // locals: 2=len, 3=data, 4=i, 5=j, 6=pa, 7=pb, 8=b, 9=tmp
        let mut f = Function::new([(8, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(7));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::End);
        f
    }

    fn build_fn_write_stream(&self) -> Function {
        // params: 0=stream_handle, 1=str_ptr
        // locals: 2=rem, 3=cur_ptr, 4=chunk
        let write_flush = self.wasi_write_flush.unwrap();
        let drop_stream = self.wasi_drop_stream.unwrap();
        let mut f = Function::new([(3, ValType::I32)]);

        // If HTTP stdout-capture mode is active, append str_ptr to the capture buffer instead of writing to stdout.
        if let (Some(cap_active), Some(cap_str)) =
            (self.http_capture_active_global, self.http_capture_str_global)
        {
            f.instruction(&Instruction::GlobalGet(cap_active));
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::GlobalGet(cap_str));
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::Call(self.fn_str_concat));
            f.instruction(&Instruction::GlobalSet(cap_str));
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::Call(drop_stream));
            f.instruction(&Instruction::Return);
            f.instruction(&Instruction::End);
        }

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));

        // chunk = min(rem, 4096)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(4096));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(4096));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::Select);
        f.instruction(&Instruction::LocalSet(4));

        // blocking-write-and-flush(stream, cur_ptr, chunk, retptr=0)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(write_flush));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // drop output-stream resource handle
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Call(drop_stream));
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // User Function & Entrypoint Compilation
    // =========================================================================

    fn compile_user_function(&mut self, func: &IrFunction) -> CompilerResult<Function> {
        let mut fc = FnCompiler::new(self, &func.params, &func.locals, &func.ret);
        for stmt in &func.body {
            fc.emit_stmt(stmt)?;
        }
        // Implicit default return if function reaches end without explicit return
        if let Some(rt) = func.ret.wasm_val_type() {
            match rt {
                ValType::F64 => fc.instr(Instruction::F64Const(0.0.into())),
                ValType::I64 => fc.instr(Instruction::I64Const(0)),
                _ => fc.instr(Instruction::I32Const(0)),
            }
        }
        fc.instr(Instruction::End);
        Ok(fc.finish())
    }

    fn compile_entry_run(&mut self) -> CompilerResult<Function> {
        let mut init_locals: Vec<(String, IrType)> = Vec::new();
        let init_stmts = self.program.init_stmts.clone();
        let main_func = self.program.main_func;
        let main_has_ret = main_func
            .map(|id| self.program.functions[id].ret.wasm_val_type().is_some())
            .unwrap_or(false);
        let user_fn_base = self.user_fn_base;
        collect_init_locals(&init_stmts, &mut init_locals);
        let mut fc = FnCompiler::new(self, &[], &init_locals, &IrType::Int32);
        for stmt in &init_stmts {
            fc.emit_stmt(stmt)?;
        }
        if let Some(main_id) = main_func {
            fc.instr(Instruction::Call(user_fn_base + main_id as u32));
            if main_has_ret {
                fc.instr(Instruction::Drop);
            }
        }
        if let Some(close_fetch) = fc.ctx.fn_http_fetch_close {
            fc.instr(Instruction::Call(close_fetch));
        }
        fc.instr(Instruction::I32Const(0)); // Ok(())
        fc.instr(Instruction::End);
        Ok(fc.finish())
    }

    fn compile_http_init(&mut self) -> CompilerResult<Function> {
        let mut init_locals: Vec<(String, IrType)> = Vec::new();
        let init_stmts = self.program.init_stmts.clone();
        collect_init_locals(&init_stmts, &mut init_locals);
        let mut fc = FnCompiler::new(self, &[], &init_locals, &IrType::Void);
        for stmt in &init_stmts {
            fc.emit_stmt(stmt)?;
        }
        fc.instr(Instruction::End);
        Ok(fc.finish())
    }
}

fn collect_init_locals(stmts: &[IrStmt], locals: &mut Vec<(String, IrType)>) {
    fn ensure_local(locals: &mut Vec<(String, IrType)>, idx: u32, ty: &IrType) {
        let i = idx as usize;
        while locals.len() <= i {
            locals.push((format!("_t{}", locals.len()), IrType::Int32));
        }
        locals[i].1 = ty.clone();
    }

    fn walk_expr(expr: &IrExpr, locals: &mut Vec<(String, IrType)>) {
        match &expr.kind {
            IrExprKind::LocalGet(idx) => {
                if !matches!(expr.ty, IrType::Void | IrType::Undefined) {
                    ensure_local(locals, *idx, &expr.ty);
                }
            }
            IrExprKind::LocalSet(idx, val) => {
                walk_expr(val, locals);
                ensure_local(locals, *idx, &val.ty);
            }
            IrExprKind::GlobalSet(_, v)
            | IrExprKind::CastNumber { expr: v, .. }
            | IrExprKind::Unary { expr: v, .. }
            | IrExprKind::FieldGet { object: v, .. }
            | IrExprKind::CoerceObject { expr: v, .. }
            | IrExprKind::ArrayLen(v)
            | IrExprKind::ArrayPop { array: v, .. }
            | IrExprKind::ArrayReverse { array: v, .. }
            | IrExprKind::StringLen(v)
            | IrExprKind::StringTransform { s: v, .. }
            | IrExprKind::StringFromCharCode(v)
            | IrExprKind::ToString(v)
            | IrExprKind::ParseFloat(v)
            | IrExprKind::IsNaN(v)
            | IrExprKind::IsFinite(v)
            | IrExprKind::IsInteger(v)
            | IrExprKind::Truthy(v)
            | IrExprKind::TypeOf(v)
            | IrExprKind::JsonStringify(v)
            | IrExprKind::UnionBox { expr: v, .. }
            | IrExprKind::UnionUnbox { expr: v, .. }
            | IrExprKind::UnionTag(v)
            | IrExprKind::UnionFieldGet { expr: v, .. }
            | IrExprKind::MathUnary(_, v)
            | IrExprKind::ProcessExit(v)
            | IrExprKind::ProcessEnvGet(v)
            | IrExprKind::HttpQueryGet(v)
            | IrExprKind::HttpReqHeader(v)
            | IrExprKind::HttpReqBodyRead(v)
            | IrExprKind::HttpRespSetStatus(v)
            | IrExprKind::HttpRespWrite(v)
            | IrExprKind::HttpFetchHeader(v)
            | IrExprKind::HttpFetchRead(v)
            | IrExprKind::WsClose(v)
            | IrExprKind::JsonEncode(v)
            | IrExprKind::UrlEncode(v)
            | IrExprKind::UrlDecode(v)
            | IrExprKind::HttpRespWriteJson { value: v, .. }
            | IrExprKind::HttpRespWriteForm(v)
            | IrExprKind::InstanceOf { expr: v, .. } => walk_expr(v, locals),
            IrExprKind::HttpRespSetHeader {
                name: left,
                value: right,
                ..
            }
            | IrExprKind::WsConnect {
                url: left,
                headers: right,
            }
            | IrExprKind::WsSend {
                handle: left,
                message: right,
                ..
            }
            | IrExprKind::WsRecv {
                handle: left,
                timeout_ms: right,
            }
            | IrExprKind::JsonGet {
                json: left,
                path: right,
            }
            | IrExprKind::JsonHas {
                json: left,
                path: right,
            }
            | IrExprKind::JsonLen {
                json: left,
                path: right,
            }
            | IrExprKind::FormGet {
                form: left,
                key: right,
            }
            | IrExprKind::FormHas {
                form: left,
                key: right,
            }
            | IrExprKind::HttpRespWriteFormField {
                key: left,
                value: right,
            } => {
                walk_expr(left, locals);
                walk_expr(right, locals);
            }
            IrExprKind::JsonSet {
                obj, key, value, ..
            }
            | IrExprKind::FormAppend {
                form: obj,
                key,
                value,
            } => {
                walk_expr(obj, locals);
                walk_expr(key, locals);
                walk_expr(value, locals);
            }
            IrExprKind::HttpFetchOpen {
                method,
                url,
                headers,
                body,
            }
            | IrExprKind::HttpFetchAll {
                method,
                url,
                headers,
                body,
            } => {
                walk_expr(method, locals);
                walk_expr(url, locals);
                walk_expr(headers, locals);
                walk_expr(body, locals);
            }
            IrExprKind::Binary { left, right, .. }
            | IrExprKind::Logical { left, right, .. }
            | IrExprKind::FieldSet {
                object: left,
                value: right,
                ..
            }
            | IrExprKind::ArrayGet {
                array: left,
                index: right,
                ..
            }
            | IrExprKind::ArrayPush {
                array: left,
                value: right,
                ..
            }
            | IrExprKind::ArrayJoin {
                array: left,
                sep: right,
                ..
            }
            | IrExprKind::ArrayIndexOf {
                array: left,
                needle: right,
                ..
            }
            | IrExprKind::ArrayConcat { left, right, .. }
            | IrExprKind::ArrayMap {
                array: left,
                callback: right,
                ..
            }
            | IrExprKind::ArrayFilter {
                array: left,
                callback: right,
                ..
            }
            | IrExprKind::ArrayForEach {
                array: left,
                callback: right,
                ..
            }
            | IrExprKind::ArraySomeEvery {
                array: left,
                callback: right,
                ..
            }
            | IrExprKind::StringConcat(left, right)
            | IrExprKind::StringEq(left, right)
            | IrExprKind::StringCmp(left, right)
            | IrExprKind::StringIndexOf { s: left, needle: right }
            | IrExprKind::StringStartsEndsWith { s: left, needle: right, .. }
            | IrExprKind::StringCharCodeAt { s: left, index: right }
            | IrExprKind::StringCharAt { s: left, index: right }
            | IrExprKind::StringRepeat { s: left, count: right }
            | IrExprKind::StringSplit { s: left, sep: right }
            | IrExprKind::NumberToFixed(left, right)
            | IrExprKind::MathBinary(_, left, right) => {
                walk_expr(left, locals);
                walk_expr(right, locals);
            }
            IrExprKind::Conditional { cond, then_expr, else_expr }
            | IrExprKind::ArraySet { array: cond, index: then_expr, value: else_expr, .. }
            | IrExprKind::ArrayReduce { array: cond, callback: then_expr, init: else_expr, .. }
            | IrExprKind::StringReplace { s: cond, from: then_expr, to: else_expr, .. } => {
                walk_expr(cond, locals);
                walk_expr(then_expr, locals);
                walk_expr(else_expr, locals);
            }
            IrExprKind::ArraySlice { array: a, start: b, end: c, .. }
            | IrExprKind::StringSlice { s: a, start: b, end: c } => {
                walk_expr(a, locals);
                walk_expr(b, locals);
                if let Some(e) = c {
                    walk_expr(e, locals);
                }
            }
            IrExprKind::ParseInt(s, r) => {
                walk_expr(s, locals);
                if let Some(re) = r {
                    walk_expr(re, locals);
                }
            }
            IrExprKind::Sequence(es)
            | IrExprKind::ArrayLit { elements: es, .. }
            | IrExprKind::ConsoleLog { args: es, .. }
            | IrExprKind::Call { args: es, .. }
            | IrExprKind::NewClass { args: es, .. } => {
                for e in es {
                    walk_expr(e, locals);
                }
            }
            IrExprKind::CallClosure { callee, args, .. } => {
                walk_expr(callee, locals);
                for a in args {
                    walk_expr(a, locals);
                }
            }
            IrExprKind::MakeClosure { captures, .. } => {
                for (_, _, v) in captures {
                    walk_expr(v, locals);
                }
            }
            IrExprKind::ObjectLit { fields, .. } => {
                for (_, _, v) in fields {
                    walk_expr(v, locals);
                }
            }
            IrExprKind::Trap(Some(m)) => walk_expr(m, locals),
            _ => {}
        }
    }

    for stmt in stmts {
        match stmt {
            IrStmt::Let { local, ty, init } => {
                walk_expr(init, locals);
                ensure_local(locals, *local, ty);
            }
            IrStmt::SetGlobal { value, .. } => walk_expr(value, locals),
            IrStmt::Expr(e) => walk_expr(e, locals),
            IrStmt::Return(Some(e)) => walk_expr(e, locals),
            IrStmt::Block(b) => collect_init_locals(b, locals),
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                walk_expr(cond, locals);
                collect_init_locals(then_body, locals);
                collect_init_locals(else_body, locals);
            }
            IrStmt::While { cond, body, .. } | IrStmt::DoWhile { cond, body, .. } => {
                walk_expr(cond, locals);
                collect_init_locals(body, locals);
            }
            IrStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(i) = init {
                    collect_init_locals(std::slice::from_ref(i.as_ref()), locals);
                }
                if let Some(c) = cond {
                    walk_expr(c, locals);
                }
                if let Some(u) = update {
                    walk_expr(u, locals);
                }
                collect_init_locals(body, locals);
            }
            _ => {}
        }
    }
}

struct FnCompiler<'a, 'b> {
    ctx: &'b mut CodegenCtx<'a>,
    param_count: u32,
    extra_locals: Vec<ValType>,
    ret_ty: IrType,
    instrs: Vec<Instruction<'static>>,
    block_depth: u32,
    loop_stack: Vec<LoopFrame>,
}

impl<'a, 'b> FnCompiler<'a, 'b> {
    fn new(
        ctx: &'b mut CodegenCtx<'a>,
        params: &[(String, IrType)],
        locals: &[(String, IrType)],
        ret: &IrType,
    ) -> Self {
        let extra_locals = locals.iter().map(|(_, t)| t.wasm_storage_type()).collect();
        Self {
            ctx,
            param_count: params.len() as u32,
            extra_locals,
            ret_ty: ret.clone(),
            instrs: Vec::new(),
            block_depth: 0,
            loop_stack: Vec::new(),
        }
    }

    fn alloc_temp(&mut self, vt: ValType) -> u32 {
        let idx = self.param_count + self.extra_locals.len() as u32;
        self.extra_locals.push(vt);
        idx
    }

    fn instr(&mut self, i: Instruction<'static>) {
        self.instrs.push(i);
    }

    fn finish(self) -> Function {
        let locals: Vec<(u32, ValType)> = self.extra_locals.into_iter().map(|vt| (1, vt)).collect();
        let mut f = Function::new(locals);
        for i in self.instrs {
            f.instruction(&i);
        }
        f
    }

    fn emit_stmt(&mut self, stmt: &IrStmt) -> CompilerResult<()> {
        match stmt {
            IrStmt::Let { local, init, .. } => {
                self.emit_expr_value(init)?;
                self.instr(Instruction::LocalSet(*local));
            }
            IrStmt::SetGlobal { global, value, .. } => {
                self.emit_expr_value(value)?;
                self.instr(Instruction::GlobalSet(
                    self.ctx.user_global_base + *global as u32,
                ));
            }
            IrStmt::Expr(e) => {
                let produced = self.emit_expr(e)?;
                if produced {
                    self.instr(Instruction::Drop);
                }
            }
            IrStmt::Block(stmts) => {
                for s in stmts {
                    self.emit_stmt(s)?;
                }
            }
            IrStmt::If {
                cond,
                then_body,
                else_body,
            } => {
                self.emit_truthy(cond)?;
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                for s in then_body {
                    self.emit_stmt(s)?;
                }
                if !else_body.is_empty() {
                    self.instr(Instruction::Else);
                    for s in else_body {
                        self.emit_stmt(s)?;
                    }
                }
                self.instr(Instruction::End);
                self.block_depth -= 1;
            }
            IrStmt::While { label, cond, body } => {
                self.instr(Instruction::Block(BlockType::Empty));
                let break_depth = self.block_depth;
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                let continue_depth = self.block_depth;
                self.block_depth += 1;
                self.loop_stack.push(LoopFrame {
                    label: label.clone(),
                    break_depth,
                    continue_depth,
                });

                self.emit_truthy(cond)?;
                self.instr(Instruction::I32Eqz);
                self.instr(Instruction::BrIf(1)); // break

                for s in body {
                    self.emit_stmt(s)?;
                }
                self.instr(Instruction::Br(0)); // continue loop

                self.loop_stack.pop();
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
            }
            IrStmt::DoWhile { label, body, cond } => {
                self.instr(Instruction::Block(BlockType::Empty));
                let break_depth = self.block_depth;
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Block(BlockType::Empty));
                let continue_depth = self.block_depth;
                self.block_depth += 1;
                self.loop_stack.push(LoopFrame {
                    label: label.clone(),
                    break_depth,
                    continue_depth,
                });

                for s in body {
                    self.emit_stmt(s)?;
                }

                self.loop_stack.pop();
                self.instr(Instruction::End); // end $continue
                self.block_depth -= 1;

                self.emit_truthy(cond)?;
                self.instr(Instruction::BrIf(0)); // back to loop

                self.instr(Instruction::End); // end $loop
                self.block_depth -= 1;
                self.instr(Instruction::End); // end $break
                self.block_depth -= 1;
            }
            IrStmt::For {
                label,
                init,
                cond,
                update,
                body,
            } => {
                if let Some(i) = init {
                    self.emit_stmt(i)?;
                }
                self.instr(Instruction::Block(BlockType::Empty));
                let break_depth = self.block_depth;
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;

                if let Some(c) = cond {
                    self.emit_truthy(c)?;
                    self.instr(Instruction::I32Eqz);
                    self.instr(Instruction::BrIf(1)); // break
                }

                self.instr(Instruction::Block(BlockType::Empty));
                let continue_depth = self.block_depth;
                self.block_depth += 1;
                self.loop_stack.push(LoopFrame {
                    label: label.clone(),
                    break_depth,
                    continue_depth,
                });

                for s in body {
                    self.emit_stmt(s)?;
                }

                self.loop_stack.pop();
                self.instr(Instruction::End); // end $continue
                self.block_depth -= 1;

                if let Some(u) = update {
                    if self.emit_expr(u)? {
                        self.instr(Instruction::Drop);
                    }
                }
                self.instr(Instruction::Br(0)); // next iteration

                self.instr(Instruction::End); // end $loop
                self.block_depth -= 1;
                self.instr(Instruction::End); // end $break
                self.block_depth -= 1;
            }
            IrStmt::Break(label) => {
                let frame = self
                    .find_loop(label.as_deref())
                    .ok_or_else(|| CompilerError::Codegen("break outside loop".to_string()))?;
                let rel = self.block_depth - 1 - frame.break_depth;
                self.instr(Instruction::Br(rel));
            }
            IrStmt::Continue(label) => {
                let frame = self
                    .find_loop(label.as_deref())
                    .ok_or_else(|| CompilerError::Codegen("continue outside loop".to_string()))?;
                let rel = self.block_depth - 1 - frame.continue_depth;
                self.instr(Instruction::Br(rel));
            }
            IrStmt::Return(opt) => {
                if let Some(e) = opt {
                    if self.ret_ty.wasm_val_type().is_some() {
                        self.emit_expr_value(e)?;
                    } else if self.emit_expr(e)? {
                        self.instr(Instruction::Drop);
                    }
                } else if let Some(rt) = self.ret_ty.wasm_val_type() {
                    match rt {
                        ValType::F64 => self.instr(Instruction::F64Const(0.0.into())),
                        ValType::I64 => self.instr(Instruction::I64Const(0)),
                        _ => self.instr(Instruction::I32Const(0)),
                    }
                }
                self.instr(Instruction::Return);
            }
        }
        Ok(())
    }

    fn find_loop(&self, label: Option<&str>) -> Option<LoopFrame> {
        match label {
            Some(l) => self
                .loop_stack
                .iter()
                .rev()
                .find(|f| f.label.as_deref() == Some(l))
                .cloned(),
            None => self.loop_stack.last().cloned(),
        }
    }

    /// Emits `expr` and guarantees a Wasm value of `expr.ty.wasm_storage_type()` is on the stack.
    fn emit_expr_value(&mut self, expr: &IrExpr) -> CompilerResult<()> {
        let produced = self.emit_expr(expr)?;
        if !produced {
            match expr.ty.wasm_storage_type() {
                ValType::F64 => self.instr(Instruction::F64Const(0.0.into())),
                ValType::I64 => self.instr(Instruction::I64Const(0)),
                _ => self.instr(Instruction::I32Const(0)),
            }
        }
        Ok(())
    }

    /// Emits `expr`, returning `true` if a Wasm value was pushed onto the stack.
    fn emit_expr(&mut self, expr: &IrExpr) -> CompilerResult<bool> {
        match &expr.kind {
            IrExprKind::Number(n) => {
                self.instr(Instruction::F64Const((*n).into()));
                Ok(true)
            }
            IrExprKind::Int32(n) => {
                self.instr(Instruction::I32Const(*n));
                Ok(true)
            }
            IrExprKind::Bool(b) => {
                self.instr(Instruction::I32Const(if *b { 1 } else { 0 }));
                Ok(true)
            }
            IrExprKind::String(s) => {
                let ptr = self.ctx.intern_string(s);
                self.instr(Instruction::I32Const(ptr as i32));
                Ok(true)
            }
            IrExprKind::BigInt(n) => {
                self.instr(Instruction::I64Const(*n));
                Ok(true)
            }
            IrExprKind::Null => {
                self.instr(Instruction::I32Const(0));
                Ok(true)
            }
            IrExprKind::Undefined => {
                if expr.ty.wasm_val_type().is_some() {
                    self.instr(Instruction::I32Const(0));
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            IrExprKind::LocalGet(idx) => {
                self.instr(Instruction::LocalGet(*idx));
                Ok(true)
            }
            IrExprKind::LocalSet(idx, val) => {
                self.emit_expr_value(val)?;
                self.instr(Instruction::LocalTee(*idx));
                Ok(true)
            }
            IrExprKind::GlobalGet(gid) => {
                self.instr(Instruction::GlobalGet(
                    self.ctx.user_global_base + *gid as u32,
                ));
                Ok(true)
            }
            IrExprKind::GlobalSet(gid, val) => {
                let tmp = self.alloc_temp(val.ty.wasm_storage_type());
                self.emit_expr_value(val)?;
                self.instr(Instruction::LocalTee(tmp));
                self.instr(Instruction::GlobalSet(
                    self.ctx.user_global_base + *gid as u32,
                ));
                self.instr(Instruction::LocalGet(tmp));
                Ok(true)
            }
            IrExprKind::CastNumber { expr: inner, target } => {
                let src_vt = inner.ty.wasm_storage_type();
                let dst_vt = target.wasm_storage_type();
                self.emit_expr_value(inner)?;
                match (src_vt, dst_vt) {
                    (ValType::F64, ValType::I64) => self.instr(Instruction::I64TruncSatF64S),
                    (ValType::F64, ValType::I32) => self.instr(Instruction::I32TruncSatF64S),
                    (ValType::I64, ValType::F64) => self.instr(Instruction::F64ConvertI64S),
                    (ValType::I64, ValType::I32) => self.instr(Instruction::I32WrapI64),
                    (ValType::I32, ValType::F64) => self.instr(Instruction::F64ConvertI32S),
                    (ValType::I32, ValType::I64) => self.instr(Instruction::I64ExtendI32S),
                    _ => {}
                }
                Ok(true)
            }
            IrExprKind::Unary { op, expr: inner } => {
                match op {
                    UnaryOp::Neg => {
                        let vt = inner.ty.wasm_storage_type();
                        match vt {
                            ValType::F64 => {
                                self.emit_expr_value(inner)?;
                                self.instr(Instruction::F64Neg);
                            }
                            ValType::I64 => {
                                self.instr(Instruction::I64Const(0));
                                self.emit_expr_value(inner)?;
                                self.instr(Instruction::I64Sub);
                            }
                            _ => {
                                self.instr(Instruction::I32Const(0));
                                self.emit_expr_value(inner)?;
                                self.instr(Instruction::I32Sub);
                            }
                        }
                    }
                    UnaryOp::BitNot => {
                        let vt = inner.ty.wasm_storage_type();
                        self.emit_expr_value(inner)?;
                        match vt {
                            ValType::F64 => {
                                self.instr(Instruction::I32TruncSatF64S);
                                self.instr(Instruction::I32Const(-1));
                                self.instr(Instruction::I32Xor);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            ValType::I64 => {
                                self.instr(Instruction::I64Const(-1));
                                self.instr(Instruction::I64Xor);
                            }
                            _ => {
                                self.instr(Instruction::I32Const(-1));
                                self.instr(Instruction::I32Xor);
                            }
                        }
                    }
                    UnaryOp::Not => {
                        self.emit_truthy(inner)?;
                        self.instr(Instruction::I32Eqz);
                    }
                }
                Ok(true)
            }
            IrExprKind::Binary { op, left, right } => {
                self.emit_binary(*op, left, right)?;
                Ok(true)
            }
            IrExprKind::Logical { op, left, right } => {
                let res_vt = expr.ty.wasm_storage_type();
                let tmp = self.alloc_temp(left.ty.wasm_storage_type());
                self.emit_expr_value(left)?;
                self.instr(Instruction::LocalSet(tmp));
                self.emit_truthy_of_local(tmp, &left.ty);
                match op {
                    LogicalOp::And => {
                        self.instr(Instruction::If(BlockType::Result(res_vt)));
                        self.block_depth += 1;
                        self.emit_expr_value(right)?;
                        self.instr(Instruction::Else);
                        self.instr(Instruction::LocalGet(tmp));
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                    }
                    LogicalOp::Or => {
                        self.instr(Instruction::If(BlockType::Result(res_vt)));
                        self.block_depth += 1;
                        self.instr(Instruction::LocalGet(tmp));
                        self.instr(Instruction::Else);
                        self.emit_expr_value(right)?;
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                    }
                }
                Ok(true)
            }
            IrExprKind::Conditional {
                cond,
                then_expr,
                else_expr,
            } => {
                self.emit_truthy(cond)?;
                let bt = match expr.ty.wasm_val_type() {
                    Some(vt) => BlockType::Result(vt),
                    None => BlockType::Empty,
                };
                self.instr(Instruction::If(bt));
                self.block_depth += 1;
                if expr.ty.wasm_val_type().is_some() {
                    self.emit_expr_value(then_expr)?;
                    self.instr(Instruction::Else);
                    self.emit_expr_value(else_expr)?;
                } else {
                    if self.emit_expr(then_expr)? {
                        self.instr(Instruction::Drop);
                    }
                    self.instr(Instruction::Else);
                    if self.emit_expr(else_expr)? {
                        self.instr(Instruction::Drop);
                    }
                }
                self.instr(Instruction::End);
                self.block_depth -= 1;
                Ok(expr.ty.wasm_val_type().is_some())
            }
            IrExprKind::Sequence(items) => {
                if items.is_empty() {
                    return Ok(false);
                }
                for item in &items[..items.len() - 1] {
                    if self.emit_expr(item)? {
                        self.instr(Instruction::Drop);
                    }
                }
                self.emit_expr(items.last().unwrap())
            }
            IrExprKind::Call { func, args } => {
                for a in args {
                    self.emit_expr_value(a)?;
                }
                self.instr(Instruction::Call(self.ctx.user_fn_base + *func as u32));
                Ok(self.ctx.program.functions[*func].ret.wasm_val_type().is_some())
            }
            IrExprKind::CallClosure { callee, args, sig } => {
                let clos = self.alloc_temp(ValType::I32);
                self.emit_expr_value(callee)?;
                self.instr(Instruction::LocalSet(clos));

                // param 0 is env_ptr at [clos + 4]
                self.instr(Instruction::LocalGet(clos));
                self.instr(Instruction::I32Load(mem(4, 2)));
                for a in args {
                    self.emit_expr_value(a)?;
                }
                // table index at [clos + 0]
                self.instr(Instruction::LocalGet(clos));
                self.instr(Instruction::I32Load(mem(0, 2)));

                let mut params = vec![ValType::I32];
                params.extend(sig.params.iter().map(|p| p.ty.wasm_storage_type()));
                let results: Vec<ValType> = sig.ret.wasm_val_type().into_iter().collect();
                let tidx = self.ctx.intern_type(params, results);
                self.instr(Instruction::CallIndirect {
                    type_index: tidx,
                    table_index: 0,
                });
                Ok(sig.ret.wasm_val_type().is_some())
            }
            IrExprKind::MakeClosure {
                func,
                captures,
                env_size,
            } => {
                let slot = *self
                    .ctx
                    .closure_table_slots
                    .get(func)
                    .ok_or_else(|| CompilerError::Codegen(format!("missing closure slot for fn {func}")))?;
                let env_ptr = self.alloc_temp(ValType::I32);
                if *env_size > 0 && !captures.is_empty() {
                    self.instr(Instruction::I32Const(*env_size as i32));
                    self.instr(Instruction::Call(self.ctx.fn_alloc));
                    self.instr(Instruction::LocalSet(env_ptr));
                    for (off, ty, val) in captures {
                        self.instr(Instruction::LocalGet(env_ptr));
                        self.emit_expr_value(val)?;
                        self.emit_store_for_type(ty, *off);
                    }
                } else {
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::LocalSet(env_ptr));
                }
                let clos = self.alloc_temp(ValType::I32);
                self.instr(Instruction::I32Const(8));
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalTee(clos));
                self.instr(Instruction::I32Const(slot as i32));
                self.instr(Instruction::I32Store(mem(0, 2)));
                self.instr(Instruction::LocalGet(clos));
                self.instr(Instruction::LocalGet(env_ptr));
                self.instr(Instruction::I32Store(mem(4, 2)));
                self.instr(Instruction::LocalGet(clos));
                Ok(true)
            }
            IrExprKind::ObjectLit { layout, fields } => {
                let ptr = self.alloc_temp(ValType::I32);
                self.instr(Instruction::I32Const(layout.total_size as i32));
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalSet(ptr));
                for (off, fty, val) in fields {
                    self.instr(Instruction::LocalGet(ptr));
                    self.emit_expr_value(val)?;
                    self.emit_store_for_type(fty, *off);
                }
                self.instr(Instruction::LocalGet(ptr));
                Ok(true)
            }
            IrExprKind::FieldGet { object, offset } => {
                self.emit_expr_value(object)?;
                self.emit_load_for_type(&expr.ty, *offset);
                Ok(true)
            }
            IrExprKind::FieldSet {
                object,
                offset,
                value,
            } => {
                let obj = self.alloc_temp(ValType::I32);
                let val = self.alloc_temp(value.ty.wasm_storage_type());
                self.emit_expr_value(object)?;
                self.instr(Instruction::LocalSet(obj));
                self.emit_expr_value(value)?;
                self.instr(Instruction::LocalTee(val));
                self.instr(Instruction::Drop);
                self.instr(Instruction::LocalGet(obj));
                self.instr(Instruction::LocalGet(val));
                self.emit_store_for_type(&value.ty, *offset);
                self.instr(Instruction::LocalGet(val));
                Ok(true)
            }
            IrExprKind::CoerceObject {
                expr: src,
                src_layout,
                dst_layout,
            } => {
                let sptr = self.alloc_temp(ValType::I32);
                let dptr = self.alloc_temp(ValType::I32);
                self.emit_expr_value(src)?;
                self.instr(Instruction::LocalSet(sptr));
                self.instr(Instruction::I32Const(dst_layout.total_size as i32));
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalSet(dptr));
                for df in &dst_layout.fields {
                    self.instr(Instruction::LocalGet(dptr));
                    if let Some(sf) = src_layout.field(&df.name) {
                        self.instr(Instruction::LocalGet(sptr));
                        self.emit_load_for_type(&sf.ty, sf.offset);
                        // If dst is tagged union and src isn't, box it!
                        if let IrType::Union(vs) = &df.ty {
                            if !matches!(sf.ty, IrType::Union(_)) {
                                if let UnionRepr::TaggedBox(variants) = IrType::union_repr(vs) {
                                    if let Some(tag) = variants
                                        .iter()
                                        .position(|v| v.widen() == sf.ty.widen())
                                    {
                                        self.emit_box_top_of_stack(&sf.ty, tag as u32);
                                    }
                                }
                            }
                        }
                    } else {
                        match df.ty.wasm_storage_type() {
                            ValType::F64 => self.instr(Instruction::F64Const(0.0.into())),
                            ValType::I64 => self.instr(Instruction::I64Const(0)),
                            _ => self.instr(Instruction::I32Const(0)),
                        }
                    }
                    self.emit_store_for_type(&df.ty, df.offset);
                }
                self.instr(Instruction::LocalGet(dptr));
                Ok(true)
            }
            IrExprKind::NewClass { class_id, args } => {
                let cls = &self.ctx.program.classes[*class_id];
                let total_size = cls.total_size;
                let ctor = cls.constructor;
                let ptr = self.alloc_temp(ValType::I32);
                self.instr(Instruction::I32Const(total_size as i32));
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalTee(ptr));
                self.instr(Instruction::I32Const((*class_id as i32) + 1));
                self.instr(Instruction::I32Store(mem(0, 2)));
                if let Some(ctor_id) = ctor {
                    self.instr(Instruction::LocalGet(ptr));
                    for a in args {
                        self.emit_expr_value(a)?;
                    }
                    self.instr(Instruction::Call(self.ctx.user_fn_base + ctor_id as u32));
                }
                self.instr(Instruction::LocalGet(ptr));
                Ok(true)
            }
            IrExprKind::InstanceOf {
                expr: inner,
                valid_class_ids,
            } => {
                let ptr = self.alloc_temp(ValType::I32);
                let cid = self.alloc_temp(ValType::I32);
                let res = self.alloc_temp(ValType::I32);
                self.emit_expr_value(inner)?;
                self.instr(Instruction::LocalTee(ptr));
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(ptr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(cid));
                for &valid in valid_class_ids {
                    self.instr(Instruction::LocalGet(cid));
                    self.instr(Instruction::I32Const((valid as i32) + 1));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::LocalGet(res));
                    self.instr(Instruction::I32Or);
                    self.instr(Instruction::LocalSet(res));
                }
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(res));
                Ok(true)
            }
            IrExprKind::ArrayLit { elem_ty, elements } => {
                let (esize, _) = elem_ty.mem_size_align();
                let len = elements.len() as i32;
                let arr = self.alloc_temp(ValType::I32);
                let data = self.alloc_temp(ValType::I32);
                self.instr(Instruction::I32Const(len));
                self.instr(Instruction::I32Const(len.max(4)));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_new));
                self.instr(Instruction::LocalTee(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(data));
                for (i, el) in elements.iter().enumerate() {
                    self.instr(Instruction::LocalGet(data));
                    self.emit_expr_value(el)?;
                    self.emit_store_for_type(elem_ty, (i as u32) * esize);
                }
                self.instr(Instruction::LocalGet(arr));
                Ok(true)
            }
            IrExprKind::ArrayGet {
                array,
                index,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                self.emit_expr_value(array)?;
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.emit_index_i32(index)?;
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                Ok(true)
            }
            IrExprKind::ArraySet {
                array,
                index,
                value,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let addr = self.alloc_temp(ValType::I32);
                let val = self.alloc_temp(elem_ty.wasm_storage_type());
                self.emit_expr_value(array)?;
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.emit_index_i32(index)?;
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(addr));
                self.emit_expr_value(value)?;
                self.instr(Instruction::LocalSet(val));
                self.instr(Instruction::LocalGet(addr));
                self.instr(Instruction::LocalGet(val));
                self.emit_store_for_type(elem_ty, 0);
                self.instr(Instruction::LocalGet(val));
                Ok(true)
            }
            IrExprKind::ArrayLen(arr) => {
                self.emit_expr_value(arr)?;
                self.instr(Instruction::I32Load(mem(0, 2)));
                if matches!(expr.ty, IrType::Number) {
                    self.instr(Instruction::F64ConvertI32U);
                } else if matches!(expr.ty, IrType::BigInt) {
                    self.instr(Instruction::I64ExtendI32U);
                }
                Ok(true)
            }
            IrExprKind::ArrayPush {
                array,
                value,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let val = self.alloc_temp(elem_ty.wasm_storage_type());
                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(value)?;
                self.instr(Instruction::LocalSet(val));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalTee(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_grow));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(val));
                self.emit_store_for_type(elem_ty, 0);

                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalTee(len));
                self.instr(Instruction::I32Store(mem(0, 2)));

                self.instr(Instruction::LocalGet(len));
                if matches!(expr.ty, IrType::Number) {
                    self.instr(Instruction::F64ConvertI32U);
                } else if matches!(expr.ty, IrType::BigInt) {
                    self.instr(Instruction::I64ExtendI32U);
                }
                Ok(true)
            }
            IrExprKind::ArrayPop { array, elem_ty } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalTee(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Sub);
                self.instr(Instruction::LocalTee(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32Store(mem(0, 2)));
                self.instr(Instruction::Drop);

                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                Ok(true)
            }
            IrExprKind::ArraySlice {
                array,
                start,
                end,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                self.emit_expr_value(array)?;
                self.emit_as_f64(start)?;
                if let Some(e) = end {
                    self.emit_as_f64(e)?;
                    self.instr(Instruction::I32Const(1));
                } else {
                    self.instr(Instruction::F64Const(0.0.into()));
                    self.instr(Instruction::I32Const(0));
                }
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_slice));
                Ok(true)
            }
            IrExprKind::ArrayJoin {
                array,
                sep,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let sep_l = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let data = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let out = self.alloc_temp(ValType::I32);
                let el = self.alloc_temp(elem_ty.wasm_storage_type());

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(sep)?;
                self.instr(Instruction::LocalSet(sep_l));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(data));
                self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                self.instr(Instruction::LocalSet(out));

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::LocalGet(sep_l));
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
                self.instr(Instruction::LocalSet(out));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(data));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                self.instr(Instruction::LocalSet(el));

                self.instr(Instruction::LocalGet(out));
                self.emit_local_to_string(el, elem_ty)?;
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
                self.instr(Instruction::LocalSet(out));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(out));
                Ok(true)
            }
            IrExprKind::ArrayIndexOf {
                array,
                needle,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let ndl = self.alloc_temp(elem_ty.wasm_storage_type());
                let len = self.alloc_temp(ValType::I32);
                let data = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let res = self.alloc_temp(ValType::I32);

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(needle)?;
                self.instr(Instruction::LocalSet(ndl));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(data));
                self.instr(Instruction::I32Const(-1));
                self.instr(Instruction::LocalSet(res));

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(data));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                self.instr(Instruction::LocalGet(ndl));
                if elem_ty.is_string_like() {
                    self.instr(Instruction::Call(self.ctx.fn_str_eq));
                } else {
                    match elem_ty.wasm_storage_type() {
                        ValType::F64 => self.instr(Instruction::F64Eq),
                        ValType::I64 => self.instr(Instruction::I64Eq),
                        _ => self.instr(Instruction::I32Eq),
                    }
                }
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalSet(res));
                self.instr(Instruction::Br(2));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(res));
                self.instr(Instruction::F64ConvertI32S);
                Ok(true)
            }
            IrExprKind::ArrayReverse { array, elem_ty } => {
                let (esize, _) = elem_ty.mem_size_align();
                self.emit_expr_value(array)?;
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_reverse));
                Ok(true)
            }
            IrExprKind::ArrayConcat {
                left,
                right,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                self.emit_expr_value(left)?;
                self.emit_expr_value(right)?;
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_concat));
                Ok(true)
            }
            IrExprKind::ArrayMap {
                array,
                callback,
                src_elem,
                dst_elem,
            } => {
                let (src_sz, _) = src_elem.mem_size_align();
                let (dst_sz, _) = dst_elem.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let cb = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let sdata = self.alloc_temp(ValType::I32);
                let out = self.alloc_temp(ValType::I32);
                let ddata = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(callback)?;
                self.instr(Instruction::LocalSet(cb));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(sdata));

                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32Const(dst_sz as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_new));
                self.instr(Instruction::LocalTee(out));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(ddata));

                let cb_tidx = self.closure_type_idx_for_cb(&callback.ty)?;

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(ddata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(dst_sz as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);

                // env_ptr
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(4, 2)));
                // arg 0: sdata[i]
                self.instr(Instruction::LocalGet(sdata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(src_sz as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(src_elem, 0);
                // optional arg 1: index if callback accepts >= 2 params
                if let IrType::Function(sig) = &callback.ty {
                    if sig.params.len() >= 2 {
                        self.instr(Instruction::LocalGet(i));
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                // fn table slot
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::CallIndirect {
                    type_index: cb_tidx,
                    table_index: 0,
                });
                self.emit_store_for_type(dst_elem, 0);

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(out));
                Ok(true)
            }
            IrExprKind::ArrayFilter {
                array,
                callback,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let cb = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let sdata = self.alloc_temp(ValType::I32);
                let out = self.alloc_temp(ValType::I32);
                let olen = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let el = self.alloc_temp(elem_ty.wasm_storage_type());

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(callback)?;
                self.instr(Instruction::LocalSet(cb));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(sdata));

                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_new));
                self.instr(Instruction::LocalSet(out));

                let cb_tidx = self.closure_type_idx_for_cb(&callback.ty)?;

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(sdata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                self.instr(Instruction::LocalSet(el));

                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalGet(el));
                if let IrType::Function(sig) = &callback.ty {
                    if sig.params.len() >= 2 {
                        self.instr(Instruction::LocalGet(i));
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::CallIndirect {
                    type_index: cb_tidx,
                    table_index: 0,
                });
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalTee(olen));
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::Call(self.ctx.fn_arr_grow));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalGet(olen));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(el));
                self.emit_store_for_type(elem_ty, 0);
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::LocalGet(olen));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Store(mem(0, 2)));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(out));
                Ok(true)
            }
            IrExprKind::ArrayReduce {
                array,
                callback,
                init,
                elem_ty,
                acc_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let cb = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let sdata = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let acc = self.alloc_temp(acc_ty.wasm_storage_type());

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(callback)?;
                self.instr(Instruction::LocalSet(cb));
                self.emit_expr_value(init)?;
                self.instr(Instruction::LocalSet(acc));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(sdata));

                let cb_tidx = self.closure_type_idx_for_cb(&callback.ty)?;

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalGet(acc));
                self.instr(Instruction::LocalGet(sdata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                if let IrType::Function(sig) = &callback.ty {
                    if sig.params.len() >= 3 {
                        self.instr(Instruction::LocalGet(i));
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::CallIndirect {
                    type_index: cb_tidx,
                    table_index: 0,
                });
                self.instr(Instruction::LocalSet(acc));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(acc));
                Ok(true)
            }
            IrExprKind::ArrayForEach {
                array,
                callback,
                elem_ty,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let cb = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let sdata = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(callback)?;
                self.instr(Instruction::LocalSet(cb));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(sdata));

                let cb_tidx = self.closure_type_idx_for_cb(&callback.ty)?;
                let cb_has_ret = if let IrType::Function(sig) = &callback.ty {
                    sig.ret.wasm_val_type().is_some()
                } else {
                    false
                };

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalGet(sdata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                if let IrType::Function(sig) = &callback.ty {
                    if sig.params.len() >= 2 {
                        self.instr(Instruction::LocalGet(i));
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::CallIndirect {
                    type_index: cb_tidx,
                    table_index: 0,
                });
                if cb_has_ret {
                    self.instr(Instruction::Drop);
                }

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
                Ok(false)
            }
            IrExprKind::ArraySomeEvery {
                array,
                callback,
                elem_ty,
                is_every,
            } => {
                let (esize, _) = elem_ty.mem_size_align();
                let arr = self.alloc_temp(ValType::I32);
                let cb = self.alloc_temp(ValType::I32);
                let len = self.alloc_temp(ValType::I32);
                let sdata = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let res = self.alloc_temp(ValType::I32);

                self.emit_expr_value(array)?;
                self.instr(Instruction::LocalSet(arr));
                self.emit_expr_value(callback)?;
                self.instr(Instruction::LocalSet(cb));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(sdata));
                self.instr(Instruction::I32Const(if *is_every { 1 } else { 0 }));
                self.instr(Instruction::LocalSet(res));

                let cb_tidx = self.closure_type_idx_for_cb(&callback.ty)?;

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalGet(sdata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                if let IrType::Function(sig) = &callback.ty {
                    if sig.params.len() >= 2 {
                        self.instr(Instruction::LocalGet(i));
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                self.instr(Instruction::LocalGet(cb));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::CallIndirect {
                    type_index: cb_tidx,
                    table_index: 0,
                });
                if *is_every {
                    self.instr(Instruction::I32Eqz);
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::Br(2));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                } else {
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::I32Const(1));
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::Br(2));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                }

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(res));
                Ok(true)
            }
            IrExprKind::StringConcat(a, b) => {
                self.emit_expr_value(a)?;
                self.emit_expr_value(b)?;
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
                Ok(true)
            }
            IrExprKind::StringLen(s) => {
                self.emit_expr_value(s)?;
                self.instr(Instruction::I32Load(mem(0, 2)));
                if matches!(expr.ty, IrType::Number) {
                    self.instr(Instruction::F64ConvertI32U);
                } else if matches!(expr.ty, IrType::BigInt) {
                    self.instr(Instruction::I64ExtendI32U);
                }
                Ok(true)
            }
            IrExprKind::StringEq(a, b) => {
                self.emit_expr_value(a)?;
                self.emit_expr_value(b)?;
                self.instr(Instruction::Call(self.ctx.fn_str_eq));
                Ok(true)
            }
            IrExprKind::StringCmp(a, b) => {
                self.emit_expr_value(a)?;
                self.emit_expr_value(b)?;
                self.instr(Instruction::Call(self.ctx.fn_str_cmp));
                Ok(true)
            }
            IrExprKind::StringSlice { s, start, end } => {
                self.emit_expr_value(s)?;
                self.emit_as_f64(start)?;
                if let Some(e) = end {
                    self.emit_as_f64(e)?;
                    self.instr(Instruction::I32Const(1));
                } else {
                    self.instr(Instruction::F64Const(0.0.into()));
                    self.instr(Instruction::I32Const(0));
                }
                self.instr(Instruction::Call(self.ctx.fn_str_slice));
                Ok(true)
            }
            IrExprKind::StringIndexOf { s, needle } => {
                self.emit_expr_value(s)?;
                self.emit_expr_value(needle)?;
                self.instr(Instruction::Call(self.ctx.fn_str_index_of));
                Ok(true)
            }
            IrExprKind::StringStartsEndsWith { s, needle, is_ends } => {
                self.emit_expr_value(s)?;
                self.emit_expr_value(needle)?;
                self.instr(Instruction::I32Const(if *is_ends { 1 } else { 0 }));
                self.instr(Instruction::Call(self.ctx.fn_str_starts_ends));
                Ok(true)
            }
            IrExprKind::StringCharCodeAt { s, index } => {
                let sp = self.alloc_temp(ValType::I32);
                let idx = self.alloc_temp(ValType::I32);
                self.emit_expr_value(s)?;
                self.instr(Instruction::LocalSet(sp));
                self.emit_index_i32(index)?;
                self.instr(Instruction::LocalTee(idx));
                self.instr(Instruction::LocalGet(sp));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::If(BlockType::Result(ValType::F64)));
                self.block_depth += 1;
                self.instr(Instruction::F64Const(f64::NAN.into()));
                self.instr(Instruction::Else);
                self.instr(Instruction::LocalGet(sp));
                self.instr(Instruction::LocalGet(idx));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load8U(mem(4, 0)));
                self.instr(Instruction::F64ConvertI32U);
                self.instr(Instruction::End);
                self.block_depth -= 1;
                Ok(true)
            }
            IrExprKind::StringCharAt { s, index } => {
                let sp = self.alloc_temp(ValType::I32);
                let idx = self.alloc_temp(ValType::F64);
                self.emit_expr_value(s)?;
                self.instr(Instruction::LocalSet(sp));
                self.emit_as_f64(index)?;
                self.instr(Instruction::LocalTee(idx));
                self.instr(Instruction::F64Const(0.0.into()));
                self.instr(Instruction::F64Lt);
                self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                self.block_depth += 1;
                self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                self.instr(Instruction::Else);
                self.instr(Instruction::LocalGet(sp));
                self.instr(Instruction::LocalGet(idx));
                self.instr(Instruction::LocalGet(idx));
                self.instr(Instruction::F64Const(1.0.into()));
                self.instr(Instruction::F64Add);
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::Call(self.ctx.fn_str_slice));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                Ok(true)
            }
            IrExprKind::StringTransform { s, op } => {
                self.emit_expr_value(s)?;
                let code = match op {
                    StringTransformOp::Trim => 0,
                    StringTransformOp::ToUpper => 1,
                    StringTransformOp::ToLower => 2,
                };
                self.instr(Instruction::I32Const(code));
                self.instr(Instruction::Call(self.ctx.fn_str_transform));
                Ok(true)
            }
            IrExprKind::StringRepeat { s, count } => {
                self.emit_expr_value(s)?;
                self.emit_as_f64(count)?;
                self.instr(Instruction::Call(self.ctx.fn_str_repeat));
                Ok(true)
            }
            IrExprKind::StringReplace { s, from, to, all } => {
                self.emit_expr_value(s)?;
                self.emit_expr_value(from)?;
                self.emit_expr_value(to)?;
                self.instr(Instruction::I32Const(if *all { 1 } else { 0 }));
                self.instr(Instruction::Call(self.ctx.fn_str_replace));
                Ok(true)
            }
            IrExprKind::StringSplit { s, sep } => {
                self.emit_expr_value(s)?;
                self.emit_expr_value(sep)?;
                self.instr(Instruction::Call(self.ctx.fn_str_split));
                Ok(true)
            }
            IrExprKind::StringFromCharCode(code) => {
                self.emit_as_f64(code)?;
                self.instr(Instruction::Call(self.ctx.fn_str_from_char_code));
                Ok(true)
            }
            IrExprKind::ToString(inner) => {
                let tmp = self.alloc_temp(inner.ty.wasm_storage_type());
                self.emit_expr_value(inner)?;
                self.instr(Instruction::LocalSet(tmp));
                self.emit_local_to_string(tmp, &inner.ty)?;
                Ok(true)
            }
            IrExprKind::NumberToFixed(num, digits) => {
                self.emit_as_f64(num)?;
                self.emit_as_f64(digits)?;
                self.instr(Instruction::Call(self.ctx.fn_f64_to_fixed));
                Ok(true)
            }
            IrExprKind::ParseFloat(s) => {
                self.emit_expr_value(s)?;
                self.instr(Instruction::Call(self.ctx.fn_parse_float));
                Ok(true)
            }
            IrExprKind::ParseInt(s, radix) => {
                self.emit_expr_value(s)?;
                if let Some(r) = radix {
                    self.emit_as_f64(r)?;
                } else {
                    self.instr(Instruction::F64Const(10.0.into()));
                }
                self.instr(Instruction::Call(self.ctx.fn_parse_int));
                Ok(true)
            }
            IrExprKind::IsNaN(inner) => {
                let t = self.alloc_temp(ValType::F64);
                self.emit_as_f64(inner)?;
                self.instr(Instruction::LocalTee(t));
                self.instr(Instruction::LocalGet(t));
                self.instr(Instruction::F64Ne);
                Ok(true)
            }
            IrExprKind::IsFinite(inner) => {
                let t = self.alloc_temp(ValType::F64);
                self.emit_as_f64(inner)?;
                self.instr(Instruction::LocalTee(t));
                self.instr(Instruction::LocalGet(t));
                self.instr(Instruction::F64Sub);
                self.instr(Instruction::F64Const(0.0.into()));
                self.instr(Instruction::F64Eq);
                Ok(true)
            }
            IrExprKind::IsInteger(inner) => {
                let t = self.alloc_temp(ValType::F64);
                self.emit_as_f64(inner)?;
                self.instr(Instruction::LocalTee(t));
                self.instr(Instruction::LocalGet(t));
                self.instr(Instruction::F64Trunc);
                self.instr(Instruction::F64Eq);
                self.instr(Instruction::LocalGet(t));
                self.instr(Instruction::F64Abs);
                self.instr(Instruction::F64Const(f64::INFINITY.into()));
                self.instr(Instruction::F64Lt);
                self.instr(Instruction::I32And);
                Ok(true)
            }
            IrExprKind::Truthy(inner) => {
                self.emit_truthy(inner)?;
                Ok(true)
            }
            IrExprKind::TypeOf(inner) => {
                self.emit_typeof(inner)?;
                Ok(true)
            }
            IrExprKind::JsonStringify(inner) => {
                let tmp = self.alloc_temp(inner.ty.wasm_storage_type());
                self.emit_expr_value(inner)?;
                self.instr(Instruction::LocalSet(tmp));
                self.emit_local_json_stringify(tmp, &inner.ty)?;
                Ok(true)
            }
            IrExprKind::UnionBox { expr: inner, tag } => {
                self.emit_expr_value(inner)?;
                self.emit_box_top_of_stack(&inner.ty, *tag);
                Ok(true)
            }
            IrExprKind::UnionUnbox {
                expr: inner,
                target_ty,
            } => {
                self.emit_expr_value(inner)?;
                match target_ty.wasm_storage_type() {
                    ValType::F64 => self.instr(Instruction::F64Load(mem(8, 3))),
                    ValType::I64 => self.instr(Instruction::I64Load(mem(8, 3))),
                    _ => self.instr(Instruction::I32Load(mem(8, 2))),
                }
                Ok(true)
            }
            IrExprKind::UnionTag(inner) => {
                let ptr = self.alloc_temp(ValType::I32);
                self.emit_expr_value(inner)?;
                self.instr(Instruction::LocalTee(ptr));
                self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(ptr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::Else);
                self.instr(Instruction::I32Const(-1));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                Ok(true)
            }
            IrExprKind::UnionFieldGet {
                expr: union_expr,
                variants,
            } => {
                let box_ptr = self.alloc_temp(ValType::I32);
                let tag = self.alloc_temp(ValType::I32);
                let payload_ptr = self.alloc_temp(ValType::I32);
                let out_vt = expr.ty.wasm_storage_type();
                let res = self.alloc_temp(out_vt);

                self.emit_expr_value(union_expr)?;
                self.instr(Instruction::LocalTee(box_ptr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(tag));
                self.instr(Instruction::LocalGet(box_ptr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(payload_ptr));

                for (vtag, foff, fty) in variants {
                    self.instr(Instruction::LocalGet(tag));
                    self.instr(Instruction::I32Const(*vtag as i32));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::LocalGet(payload_ptr));
                    self.emit_load_for_type(fty, *foff);
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                }
                self.instr(Instruction::LocalGet(res));
                Ok(true)
            }
            IrExprKind::MathUnary(op, inner) => {
                self.emit_as_f64(inner)?;
                match op {
                    MathUnaryOp::Abs => self.instr(Instruction::F64Abs),
                    MathUnaryOp::Sqrt => self.instr(Instruction::F64Sqrt),
                    MathUnaryOp::Floor => self.instr(Instruction::F64Floor),
                    MathUnaryOp::Ceil => self.instr(Instruction::F64Ceil),
                    MathUnaryOp::Trunc => self.instr(Instruction::F64Trunc),
                    MathUnaryOp::Round => {
                        // JS Math.round(x) = floor(x + 0.5)
                        self.instr(Instruction::F64Const(0.5.into()));
                        self.instr(Instruction::F64Add);
                        self.instr(Instruction::F64Floor);
                    }
                    MathUnaryOp::Sign => {
                        let v = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalTee(v));
                        self.instr(Instruction::F64Const(0.0.into()));
                        self.instr(Instruction::F64Gt);
                        self.instr(Instruction::If(BlockType::Result(ValType::F64)));
                        self.block_depth += 1;
                        self.instr(Instruction::F64Const(1.0.into()));
                        self.instr(Instruction::Else);
                        self.instr(Instruction::LocalGet(v));
                        self.instr(Instruction::F64Const(0.0.into()));
                        self.instr(Instruction::F64Lt);
                        self.instr(Instruction::If(BlockType::Result(ValType::F64)));
                        self.block_depth += 1;
                        self.instr(Instruction::F64Const((-1.0).into()));
                        self.instr(Instruction::Else);
                        self.instr(Instruction::LocalGet(v));
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                    }
                    MathUnaryOp::Sin => self.instr(Instruction::Call(self.ctx.fn_sin_f64)),
                    MathUnaryOp::Cos => self.instr(Instruction::Call(self.ctx.fn_cos_f64)),
                    MathUnaryOp::Tan => {
                        let v = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalTee(v));
                        self.instr(Instruction::Call(self.ctx.fn_sin_f64));
                        self.instr(Instruction::LocalGet(v));
                        self.instr(Instruction::Call(self.ctx.fn_cos_f64));
                        self.instr(Instruction::F64Div);
                    }
                    MathUnaryOp::Exp => self.instr(Instruction::Call(self.ctx.fn_exp_f64)),
                    MathUnaryOp::Log => self.instr(Instruction::Call(self.ctx.fn_ln_f64)),
                    MathUnaryOp::Clz32 => {
                        self.instr(Instruction::I32TruncSatF64U);
                        self.instr(Instruction::I32Clz);
                        self.instr(Instruction::F64ConvertI32U);
                    }
                }
                Ok(true)
            }
            IrExprKind::MathBinary(op, a, b) => {
                self.emit_as_f64(a)?;
                self.emit_as_f64(b)?;
                match op {
                    MathBinaryOp::Min => self.instr(Instruction::F64Min),
                    MathBinaryOp::Max => self.instr(Instruction::F64Max),
                    MathBinaryOp::Pow => self.instr(Instruction::Call(self.ctx.fn_pow_f64)),
                    MathBinaryOp::Imul => {
                        let rb = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::I32TruncSatF64S);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::I32TruncSatF64S);
                        self.instr(Instruction::I32Mul);
                        self.instr(Instruction::F64ConvertI32S);
                    }
                    MathBinaryOp::Hypot => {
                        let rb = self.alloc_temp(ValType::F64);
                        let ra = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::LocalTee(ra));
                        self.instr(Instruction::LocalGet(ra));
                        self.instr(Instruction::F64Mul);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::F64Mul);
                        self.instr(Instruction::F64Add);
                        self.instr(Instruction::F64Sqrt);
                    }
                }
                Ok(true)
            }
            IrExprKind::ConsoleLog { is_stderr, args } => {
                let get_stream = if *is_stderr {
                    self.ctx.wasi_get_stderr
                } else {
                    self.ctx.wasi_get_stdout
                };
                if let (Some(get_stream), Some(write_stream)) = (get_stream, self.ctx.fn_write_stream)
                {
                    let line = self.alloc_temp(ValType::I32);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                    self.instr(Instruction::LocalSet(line));
                    for (idx, a) in args.iter().enumerate() {
                        if idx > 0 {
                            self.instr(Instruction::LocalGet(line));
                            self.instr(Instruction::I32Const(self.ctx.str_space as i32));
                            self.instr(Instruction::Call(self.ctx.fn_str_concat));
                            self.instr(Instruction::LocalSet(line));
                        }
                        let tmp = self.alloc_temp(a.ty.wasm_storage_type());
                        self.emit_expr_value(a)?;
                        self.instr(Instruction::LocalSet(tmp));
                        self.instr(Instruction::LocalGet(line));
                        self.emit_local_to_string(tmp, &a.ty)?;
                        self.instr(Instruction::Call(self.ctx.fn_str_concat));
                        self.instr(Instruction::LocalSet(line));
                    }
                    self.instr(Instruction::LocalGet(line));
                    self.instr(Instruction::I32Const(self.ctx.str_newline as i32));
                    self.instr(Instruction::Call(self.ctx.fn_str_concat));
                    self.instr(Instruction::LocalSet(line));

                    self.instr(Instruction::Call(get_stream));
                    self.instr(Instruction::LocalGet(line));
                    self.instr(Instruction::Call(write_stream));
                }
                Ok(false)
            }
            IrExprKind::ProcessExit(code) => {
                if let Some(exit_fn) = self.ctx.wasi_exit {
                    self.emit_index_i32(code)?;
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::I32Ne); // 0 = Ok(()), 1 = Err(())
                    self.instr(Instruction::Call(exit_fn));
                }
                self.instr(Instruction::Unreachable);
                Ok(false)
            }
            IrExprKind::ProcessArgs => {
                let get_args = self
                    .ctx
                    .wasi_get_args
                    .ok_or_else(|| CompilerError::Codegen("wasi_get_args not imported".into()))?;
                // get-arguments writes (ptr: i32 @ 16, len: i32 @ 20)
                // Each element is (str_ptr: i32, str_len: i32) (8 bytes)
                let list_ptr = self.alloc_temp(ValType::I32);
                let list_len = self.alloc_temp(ValType::I32);
                let arr = self.alloc_temp(ValType::I32);
                let adata = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let sptr = self.alloc_temp(ValType::I32);
                let slen = self.alloc_temp(ValType::I32);
                let sbox = self.alloc_temp(ValType::I32);
                let j = self.alloc_temp(ValType::I32);

                self.instr(Instruction::I32Const(16));
                self.instr(Instruction::Call(get_args));
                self.instr(Instruction::I32Const(16));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(list_ptr));
                self.instr(Instruction::I32Const(20));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(list_len));

                self.instr(Instruction::LocalGet(list_len));
                self.instr(Instruction::LocalGet(list_len));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::Call(self.ctx.fn_arr_new));
                self.instr(Instruction::LocalTee(arr));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(adata));

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(list_len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(list_ptr));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(8));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(sptr));

                self.instr(Instruction::LocalGet(list_ptr));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(8));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalSet(slen));

                self.instr(Instruction::LocalGet(slen));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalTee(sbox));
                self.instr(Instruction::LocalGet(slen));
                self.instr(Instruction::I32Store(mem(0, 2)));

                // Copy slen bytes from sptr to sbox+4
                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::LocalGet(slen));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));
                self.instr(Instruction::LocalGet(sbox));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(sptr));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load8U(mem(0, 0)));
                self.instr(Instruction::I32Store8(mem(4, 0)));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(adata));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(sbox));
                self.instr(Instruction::I32Store(mem(0, 2)));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(arr));
                Ok(true)
            }
            IrExprKind::ProcessEnvGet(key) => {
                let get_env = self
                    .ctx
                    .wasi_get_env
                    .ok_or_else(|| CompilerError::Codegen("wasi_get_env not imported".into()))?;
                // get-environment writes (ptr @ 16, len @ 20); each entry is 16 bytes: (kp, kl, vp, vl)
                let key_s = self.alloc_temp(ValType::I32);
                let list_ptr = self.alloc_temp(ValType::I32);
                let list_len = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let entry = self.alloc_temp(ValType::I32);
                let kp = self.alloc_temp(ValType::I32);
                let kl = self.alloc_temp(ValType::I32);
                let vp = self.alloc_temp(ValType::I32);
                let vl = self.alloc_temp(ValType::I32);
                let j = self.alloc_temp(ValType::I32);
                let kbox = self.alloc_temp(ValType::I32);
                let vbox = self.alloc_temp(ValType::I32);
                let result = self.alloc_temp(ValType::I32);

                self.emit_expr_value(key)?;
                self.instr(Instruction::LocalSet(key_s));

                if matches!(expr.ty, IrType::String) {
                    let empty_ptr = self.ctx.intern_string("");
                    self.instr(Instruction::I32Const(empty_ptr as i32));
                    self.instr(Instruction::LocalSet(result));
                }

                self.instr(Instruction::I32Const(16));
                self.instr(Instruction::Call(get_env));
                self.instr(Instruction::I32Const(16));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(list_ptr));
                self.instr(Instruction::I32Const(20));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(list_len));

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(list_len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(list_ptr));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(16));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalTee(entry));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(kp));
                self.instr(Instruction::LocalGet(entry));
                self.instr(Instruction::I32Load(mem(4, 2)));
                self.instr(Instruction::LocalSet(kl));

                // Box key for comparison
                self.instr(Instruction::LocalGet(kl));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalTee(kbox));
                self.instr(Instruction::LocalGet(kl));
                self.instr(Instruction::I32Store(mem(0, 2)));

                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::LocalGet(kl));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));
                self.instr(Instruction::LocalGet(kbox));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(kp));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load8U(mem(0, 0)));
                self.instr(Instruction::I32Store8(mem(4, 0)));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(kbox));
                self.instr(Instruction::LocalGet(key_s));
                self.instr(Instruction::Call(self.ctx.fn_str_eq));
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(entry));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(vp));
                self.instr(Instruction::LocalGet(entry));
                self.instr(Instruction::I32Load(mem(12, 2)));
                self.instr(Instruction::LocalSet(vl));
                self.instr(Instruction::LocalGet(vl));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::Call(self.ctx.fn_alloc));
                self.instr(Instruction::LocalTee(vbox));
                self.instr(Instruction::LocalGet(vl));
                self.instr(Instruction::I32Store(mem(0, 2)));
                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::LocalGet(vl));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));
                self.instr(Instruction::LocalGet(vbox));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(vp));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::I32Load8U(mem(0, 0)));
                self.instr(Instruction::I32Store8(mem(4, 0)));
                self.instr(Instruction::LocalGet(j));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(j));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(vbox));
                self.instr(Instruction::LocalSet(result));
                self.instr(Instruction::Br(2));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(result));
                Ok(true)
            }
            IrExprKind::HttpMethod => {
                if let Some(g) = self.ctx.http_req_method_global {
                    self.instr(Instruction::GlobalGet(g));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpPath => {
                if let Some(f) = self.ctx.fn_http_req_path {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpPathWithQuery => {
                if let Some(g) = self.ctx.http_req_path_query_global {
                    self.instr(Instruction::GlobalGet(g));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpQueryRaw => {
                if let Some(f) = self.ctx.fn_http_req_query_raw {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpQueryGet(key) => {
                self.emit_expr_value(key)?;
                if let Some(f) = self.ctx.fn_http_req_query_get {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpReqHeader(name) => {
                self.emit_expr_value(name)?;
                if let Some(f) = self.ctx.fn_http_req_header {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpReqBody => {
                if let Some(f) = self.ctx.fn_http_req_body_all {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpReqBodyRead(max_bytes) => {
                self.emit_index_i32(max_bytes)?;
                if let Some(f) = self.ctx.fn_http_req_body_read {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpRespSetStatus(code) => {
                self.emit_index_i32(code)?;
                if let Some(f) = self.ctx.fn_http_resp_set_status {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                }
                Ok(false)
            }
            IrExprKind::HttpRespSetHeader {
                name,
                value,
                append,
            } => {
                self.emit_expr_value(name)?;
                self.emit_expr_value(value)?;
                if let Some(f) = self.ctx.fn_http_resp_set_header {
                    self.instr(Instruction::I32Const(if *append { 1 } else { 0 }));
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                }
                Ok(false)
            }
            IrExprKind::HttpRespWrite(chunk) => {
                self.emit_expr_value(chunk)?;
                if let Some(f) = self.ctx.fn_http_resp_write {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                }
                Ok(false)
            }
            IrExprKind::HttpFetchOpen {
                method,
                url,
                headers,
                body,
            } => {
                self.emit_expr_value(method)?;
                self.emit_expr_value(url)?;
                self.emit_expr_value(headers)?;
                self.emit_expr_value(body)?;
                if let Some(f) = self.ctx.fn_http_fetch_open {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(0));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchAll {
                method,
                url,
                headers,
                body,
            } => {
                self.emit_expr_value(method)?;
                self.emit_expr_value(url)?;
                self.emit_expr_value(headers)?;
                self.emit_expr_value(body)?;
                if let Some(f) = self.ctx.fn_http_fetch_all {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchStatus => {
                if let Some(g) = self.ctx.http_client_status_global {
                    self.instr(Instruction::GlobalGet(g));
                } else {
                    self.instr(Instruction::I32Const(0));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchHeader(name) => {
                self.emit_expr_value(name)?;
                if let Some(f) = self.ctx.fn_http_fetch_header {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchRead(max_bytes) => {
                self.emit_index_i32(max_bytes)?;
                if let Some(f) = self.ctx.fn_http_fetch_read {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchReadAll => {
                if let Some(f) = self.ctx.fn_http_fetch_read_all {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::HttpFetchClose => {
                if let Some(f) = self.ctx.fn_http_fetch_close {
                    self.instr(Instruction::Call(f));
                }
                Ok(false)
            }
            IrExprKind::WsConnect { url, headers } => {
                self.emit_expr_value(url)?;
                self.emit_expr_value(headers)?;
                if let Some(f) = self.ctx.fn_ws_connect {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(0));
                }
                Ok(true)
            }
            IrExprKind::WsSend {
                handle,
                message,
                is_binary,
            } => {
                self.emit_index_i32(handle)?;
                let msg = self.alloc_temp(ValType::I32);
                self.emit_expr_value(message)?;
                self.instr(Instruction::LocalSet(msg));
                if let Some(f) = self.ctx.solid_ws_send {
                    self.instr(Instruction::LocalGet(msg));
                    self.instr(Instruction::I32Const(4));
                    self.instr(Instruction::I32Add);
                    self.instr(Instruction::LocalGet(msg));
                    self.instr(Instruction::I32Load(mem(0, 2)));
                    self.instr(Instruction::I32Const(if *is_binary { 1 } else { 0 }));
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(0));
                }
                Ok(true)
            }
            IrExprKind::WsRecv { handle, timeout_ms } => {
                self.emit_index_i32(handle)?;
                self.emit_index_i32(timeout_ms)?;
                if let Some(f) = self.ctx.fn_ws_recv {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::I32Const(self.ctx.str_empty as i32));
                }
                Ok(true)
            }
            IrExprKind::WsRecvOk => {
                if let Some(g) = self.ctx.ws_last_ok_global {
                    self.instr(Instruction::GlobalGet(g));
                } else {
                    self.instr(Instruction::I32Const(0));
                }
                Ok(true)
            }
            IrExprKind::WsClose(handle) => {
                self.emit_index_i32(handle)?;
                if let Some(f) = self.ctx.solid_ws_close {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                }
                Ok(false)
            }
            IrExprKind::JsonEncode(inner) => {
                let tmp = self.alloc_temp(inner.ty.wasm_storage_type());
                self.emit_expr_value(inner)?;
                self.instr(Instruction::LocalSet(tmp));
                self.emit_local_json_stringify(tmp, &inner.ty)?;
                Ok(true)
            }
            IrExprKind::JsonGet { json, path } => {
                self.emit_expr_value(json)?;
                self.emit_expr_value(path)?;
                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::Call(self.ctx.fn_json_query));
                Ok(true)
            }
            IrExprKind::JsonHas { json, path } => {
                self.emit_expr_value(json)?;
                self.emit_expr_value(path)?;
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::Call(self.ctx.fn_json_query));
                Ok(true)
            }
            IrExprKind::JsonLen { json, path } => {
                self.emit_expr_value(json)?;
                self.emit_expr_value(path)?;
                self.instr(Instruction::I32Const(2));
                self.instr(Instruction::Call(self.ctx.fn_json_query));
                Ok(true)
            }
            IrExprKind::JsonSet {
                obj,
                key,
                value,
                raw,
            } => {
                let o = self.alloc_temp(ValType::I32);
                let k = self.alloc_temp(ValType::I32);
                self.emit_expr_value(obj)?;
                self.instr(Instruction::LocalSet(o));
                self.emit_expr_value(key)?;
                self.instr(Instruction::LocalSet(k));
                let raw_val = self.alloc_temp(ValType::I32);
                if *raw && value.ty.is_string_like() {
                    self.emit_expr_value(value)?;
                    self.instr(Instruction::LocalSet(raw_val));
                } else {
                    let vtmp = self.alloc_temp(value.ty.wasm_storage_type());
                    self.emit_expr_value(value)?;
                    self.instr(Instruction::LocalSet(vtmp));
                    self.emit_local_json_stringify(vtmp, &value.ty)?;
                    self.instr(Instruction::LocalSet(raw_val));
                }
                self.instr(Instruction::LocalGet(o));
                self.instr(Instruction::LocalGet(k));
                self.instr(Instruction::LocalGet(raw_val));
                self.instr(Instruction::Call(self.ctx.fn_json_set));
                Ok(true)
            }
            IrExprKind::UrlEncode(s) => {
                self.emit_expr_value(s)?;
                self.instr(Instruction::Call(self.ctx.fn_url_encode));
                Ok(true)
            }
            IrExprKind::UrlDecode(s) => {
                let tmp = self.alloc_temp(ValType::I32);
                self.emit_expr_value(s)?;
                self.instr(Instruction::LocalTee(tmp));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(tmp));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::Call(self.ctx.fn_url_decode_raw));
                Ok(true)
            }
            IrExprKind::FormGet { form, key } => {
                let fstr = self.alloc_temp(ValType::I32);
                let kstr = self.alloc_temp(ValType::I32);
                self.emit_expr_value(form)?;
                self.instr(Instruction::LocalSet(fstr));
                self.emit_expr_value(key)?;
                self.instr(Instruction::LocalSet(kstr));
                self.instr(Instruction::LocalGet(fstr));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(fstr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalGet(kstr));
                self.instr(Instruction::I32Const(0));
                self.instr(Instruction::Call(self.ctx.fn_form_get_raw));
                Ok(true)
            }
            IrExprKind::FormHas { form, key } => {
                let fstr = self.alloc_temp(ValType::I32);
                let kstr = self.alloc_temp(ValType::I32);
                self.emit_expr_value(form)?;
                self.instr(Instruction::LocalSet(fstr));
                self.emit_expr_value(key)?;
                self.instr(Instruction::LocalSet(kstr));
                self.instr(Instruction::LocalGet(fstr));
                self.instr(Instruction::I32Const(4));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalGet(fstr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalGet(kstr));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::Call(self.ctx.fn_form_get_raw));
                Ok(true)
            }
            IrExprKind::FormAppend { form, key, value } => {
                self.emit_expr_value(form)?;
                self.emit_expr_value(key)?;
                self.emit_expr_value(value)?;
                self.instr(Instruction::Call(self.ctx.fn_form_append));
                Ok(true)
            }
            IrExprKind::HttpRespWriteJson {
                value,
                raw_if_json_str,
            } => {
                let json_str = self.alloc_temp(ValType::I32);
                if *raw_if_json_str && value.ty.is_string_like() {
                    let s = self.alloc_temp(ValType::I32);
                    let b = self.alloc_temp(ValType::I32);
                    self.emit_expr_value(value)?;
                    self.instr(Instruction::LocalTee(s));
                    self.instr(Instruction::I32Load(mem(0, 2)));
                    self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                    self.block_depth += 1;
                    self.instr(Instruction::LocalGet(s));
                    self.instr(Instruction::I32Load8U(mem(4, 0)));
                    self.instr(Instruction::LocalTee(b));
                    self.instr(Instruction::I32Const(b'{' as i32));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::LocalGet(b));
                    self.instr(Instruction::I32Const(b'[' as i32));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::I32Or);
                    self.instr(Instruction::LocalGet(b));
                    self.instr(Instruction::I32Const(b'"' as i32));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::I32Or);
                    self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                    self.block_depth += 1;
                    self.instr(Instruction::LocalGet(s));
                    self.instr(Instruction::Else);
                    self.instr(Instruction::LocalGet(s));
                    self.instr(Instruction::Call(self.ctx.fn_json_escape_str));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                    self.instr(Instruction::Else);
                    self.instr(Instruction::LocalGet(s));
                    self.instr(Instruction::Call(self.ctx.fn_json_escape_str));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                    self.instr(Instruction::LocalSet(json_str));
                } else {
                    let vtmp = self.alloc_temp(value.ty.wasm_storage_type());
                    self.emit_expr_value(value)?;
                    self.instr(Instruction::LocalSet(vtmp));
                    self.emit_local_json_stringify(vtmp, &value.ty)?;
                    self.instr(Instruction::LocalSet(json_str));
                }
                if let (Some(flush_fn), Some(write_fn)) =
                    (self.ctx.fn_http_resp_flush, self.ctx.fn_http_resp_write)
                {
                    self.instr(Instruction::I32Const(self.ctx.str_ct_json as i32));
                    self.instr(Instruction::Call(flush_fn));
                    self.instr(Instruction::LocalGet(json_str));
                    self.instr(Instruction::Call(write_fn));
                }
                Ok(false)
            }
            IrExprKind::HttpRespWriteForm(form_str) => {
                let s = self.alloc_temp(ValType::I32);
                self.emit_expr_value(form_str)?;
                self.instr(Instruction::LocalSet(s));
                if let (Some(flush_fn), Some(write_fn)) =
                    (self.ctx.fn_http_resp_flush, self.ctx.fn_http_resp_write)
                {
                    self.instr(Instruction::I32Const(self.ctx.str_ct_form as i32));
                    self.instr(Instruction::Call(flush_fn));
                    self.instr(Instruction::LocalGet(s));
                    self.instr(Instruction::Call(write_fn));
                }
                Ok(false)
            }
            IrExprKind::HttpRespWriteFormField { key, value } => {
                self.emit_expr_value(key)?;
                self.emit_expr_value(value)?;
                if let Some(f) = self.ctx.fn_http_resp_write_form_field {
                    self.instr(Instruction::Call(f));
                } else {
                    self.instr(Instruction::Drop);
                    self.instr(Instruction::Drop);
                }
                Ok(false)
            }
            IrExprKind::Trap(msg) => {
                if let Some(m) = msg {
                    if let (Some(get_err), Some(write_stream)) =
                        (self.ctx.wasi_get_stderr, self.ctx.fn_write_stream)
                    {
                        let tmp = self.alloc_temp(m.ty.wasm_storage_type());
                        self.emit_expr_value(m)?;
                        self.instr(Instruction::LocalSet(tmp));
                        let line = self.alloc_temp(ValType::I32);
                        self.emit_local_to_string(tmp, &m.ty)?;
                        self.instr(Instruction::I32Const(self.ctx.str_newline as i32));
                        self.instr(Instruction::Call(self.ctx.fn_str_concat));
                        self.instr(Instruction::LocalSet(line));
                        self.instr(Instruction::Call(get_err));
                        self.instr(Instruction::LocalGet(line));
                        self.instr(Instruction::Call(write_stream));
                    }
                }
                self.instr(Instruction::Unreachable);
                Ok(false)
            }
        }
    }

    fn closure_type_idx_for_cb(&mut self, cb_ty: &IrType) -> CompilerResult<u32> {
        let IrType::Function(sig) = cb_ty else {
            return Err(CompilerError::Codegen(format!(
                "expected function type for callback, got {}",
                cb_ty.display_name()
            )));
        };
        let mut params = vec![ValType::I32];
        params.extend(sig.params.iter().map(|p| p.ty.wasm_storage_type()));
        let results: Vec<ValType> = sig.ret.wasm_val_type().into_iter().collect();
        Ok(self.ctx.intern_type(params, results))
    }

    fn emit_binary(&mut self, op: BinaryOp, left: &IrExpr, right: &IrExpr) -> CompilerResult<()> {
        // String equality & ordering
        if left.ty.is_string_like() && right.ty.is_string_like() {
            self.emit_expr_value(left)?;
            self.emit_expr_value(right)?;
            match op {
                BinaryOp::Add => self.instr(Instruction::Call(self.ctx.fn_str_concat)),
                BinaryOp::Eq => self.instr(Instruction::Call(self.ctx.fn_str_eq)),
                BinaryOp::Neq => {
                    self.instr(Instruction::Call(self.ctx.fn_str_eq));
                    self.instr(Instruction::I32Eqz);
                }
                BinaryOp::Lt => {
                    self.instr(Instruction::Call(self.ctx.fn_str_cmp));
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::I32LtS);
                }
                BinaryOp::Le => {
                    self.instr(Instruction::Call(self.ctx.fn_str_cmp));
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::I32LeS);
                }
                BinaryOp::Gt => {
                    self.instr(Instruction::Call(self.ctx.fn_str_cmp));
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::I32GtS);
                }
                BinaryOp::Ge => {
                    self.instr(Instruction::Call(self.ctx.fn_str_cmp));
                    self.instr(Instruction::I32Const(0));
                    self.instr(Instruction::I32GeS);
                }
                _ => {
                    return Err(CompilerError::Codegen(format!(
                        "unsupported string binary op {op:?}"
                    )));
                }
            }
            return Ok(());
        }

        let vt = left.ty.wasm_storage_type();
        match vt {
            ValType::F64 => {
                self.emit_expr_value(left)?;
                self.emit_expr_value(right)?;
                match op {
                    BinaryOp::Add => self.instr(Instruction::F64Add),
                    BinaryOp::Sub => self.instr(Instruction::F64Sub),
                    BinaryOp::Mul => self.instr(Instruction::F64Mul),
                    BinaryOp::Div => self.instr(Instruction::F64Div),
                    BinaryOp::Rem => {
                        let rb = self.alloc_temp(ValType::F64);
                        let ra = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::LocalTee(ra));
                        self.instr(Instruction::LocalGet(ra));
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::F64Div);
                        self.instr(Instruction::F64Trunc);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::F64Mul);
                        self.instr(Instruction::F64Sub);
                    }
                    BinaryOp::Pow => self.instr(Instruction::Call(self.ctx.fn_pow_f64)),
                    BinaryOp::BitAnd
                    | BinaryOp::BitOr
                    | BinaryOp::BitXor
                    | BinaryOp::Shl
                    | BinaryOp::Shr
                    | BinaryOp::Ushr => {
                        let rb = self.alloc_temp(ValType::F64);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::I32TruncSatF64S);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::I32TruncSatF64S);
                        match op {
                            BinaryOp::BitAnd => {
                                self.instr(Instruction::I32And);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            BinaryOp::BitOr => {
                                self.instr(Instruction::I32Or);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            BinaryOp::BitXor => {
                                self.instr(Instruction::I32Xor);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            BinaryOp::Shl => {
                                self.instr(Instruction::I32Shl);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            BinaryOp::Shr => {
                                self.instr(Instruction::I32ShrS);
                                self.instr(Instruction::F64ConvertI32S);
                            }
                            BinaryOp::Ushr => {
                                self.instr(Instruction::I32ShrU);
                                self.instr(Instruction::F64ConvertI32U);
                            }
                            _ => unreachable!(),
                        }
                    }
                    BinaryOp::Eq => self.instr(Instruction::F64Eq),
                    BinaryOp::Neq => self.instr(Instruction::F64Ne),
                    BinaryOp::Lt => self.instr(Instruction::F64Lt),
                    BinaryOp::Le => self.instr(Instruction::F64Le),
                    BinaryOp::Gt => self.instr(Instruction::F64Gt),
                    BinaryOp::Ge => self.instr(Instruction::F64Ge),
                }
            }
            ValType::I64 => {
                self.emit_expr_value(left)?;
                self.emit_expr_value(right)?;
                match op {
                    BinaryOp::Add => self.instr(Instruction::I64Add),
                    BinaryOp::Sub => self.instr(Instruction::I64Sub),
                    BinaryOp::Mul => self.instr(Instruction::I64Mul),
                    BinaryOp::Div => self.instr(Instruction::I64DivS),
                    BinaryOp::Rem => self.instr(Instruction::I64RemS),
                    BinaryOp::Pow => {
                        let rb = self.alloc_temp(ValType::I64);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::F64ConvertI64S);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::F64ConvertI64S);
                        self.instr(Instruction::Call(self.ctx.fn_pow_f64));
                        self.instr(Instruction::I64TruncSatF64S);
                    }
                    BinaryOp::BitAnd => self.instr(Instruction::I64And),
                    BinaryOp::BitOr => self.instr(Instruction::I64Or),
                    BinaryOp::BitXor => self.instr(Instruction::I64Xor),
                    BinaryOp::Shl => self.instr(Instruction::I64Shl),
                    BinaryOp::Shr => self.instr(Instruction::I64ShrS),
                    BinaryOp::Ushr => self.instr(Instruction::I64ShrU),
                    BinaryOp::Eq => self.instr(Instruction::I64Eq),
                    BinaryOp::Neq => self.instr(Instruction::I64Ne),
                    BinaryOp::Lt => self.instr(Instruction::I64LtS),
                    BinaryOp::Le => self.instr(Instruction::I64LeS),
                    BinaryOp::Gt => self.instr(Instruction::I64GtS),
                    BinaryOp::Ge => self.instr(Instruction::I64GeS),
                }
            }
            _ => {
                self.emit_expr_value(left)?;
                self.emit_expr_value(right)?;
                match op {
                    BinaryOp::Add => self.instr(Instruction::I32Add),
                    BinaryOp::Sub => self.instr(Instruction::I32Sub),
                    BinaryOp::Mul => self.instr(Instruction::I32Mul),
                    BinaryOp::Div => self.instr(Instruction::I32DivS),
                    BinaryOp::Rem => self.instr(Instruction::I32RemS),
                    BinaryOp::Pow => {
                        let rb = self.alloc_temp(ValType::I32);
                        self.instr(Instruction::LocalSet(rb));
                        self.instr(Instruction::F64ConvertI32S);
                        self.instr(Instruction::LocalGet(rb));
                        self.instr(Instruction::F64ConvertI32S);
                        self.instr(Instruction::Call(self.ctx.fn_pow_f64));
                        self.instr(Instruction::I32TruncSatF64S);
                    }
                    BinaryOp::BitAnd => self.instr(Instruction::I32And),
                    BinaryOp::BitOr => self.instr(Instruction::I32Or),
                    BinaryOp::BitXor => self.instr(Instruction::I32Xor),
                    BinaryOp::Shl => self.instr(Instruction::I32Shl),
                    BinaryOp::Shr => self.instr(Instruction::I32ShrS),
                    BinaryOp::Ushr => self.instr(Instruction::I32ShrU),
                    BinaryOp::Eq => self.instr(Instruction::I32Eq),
                    BinaryOp::Neq => self.instr(Instruction::I32Ne),
                    BinaryOp::Lt => self.instr(Instruction::I32LtS),
                    BinaryOp::Le => self.instr(Instruction::I32LeS),
                    BinaryOp::Gt => self.instr(Instruction::I32GtS),
                    BinaryOp::Ge => self.instr(Instruction::I32GeS),
                }
            }
        }
        Ok(())
    }

    fn emit_truthy(&mut self, expr: &IrExpr) -> CompilerResult<()> {
        if expr.ty.is_boolean_like() {
            self.emit_expr_value(expr)?;
            return Ok(());
        }
        let tmp = self.alloc_temp(expr.ty.wasm_storage_type());
        self.emit_expr_value(expr)?;
        self.instr(Instruction::LocalSet(tmp));
        self.emit_truthy_of_local(tmp, &expr.ty);
        Ok(())
    }

    fn emit_truthy_of_local(&mut self, local: u32, ty: &IrType) {
        if ty.is_boolean_like() {
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::I32Const(0));
            self.instr(Instruction::I32Ne);
        } else if ty.is_number_like() {
            // Truthy if x != 0 && x == x (not NaN)
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::F64Const(0.0.into()));
            self.instr(Instruction::F64Ne);
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::F64Eq);
            self.instr(Instruction::I32And);
        } else if ty.is_string_like() {
            // Truthy if ptr != 0 && len > 0
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::If(BlockType::Result(ValType::I32)));
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::I32Load(mem(0, 2)));
            self.instr(Instruction::I32Const(0));
            self.instr(Instruction::I32Ne);
            self.instr(Instruction::Else);
            self.instr(Instruction::I32Const(0));
            self.instr(Instruction::End);
        } else if matches!(ty, IrType::BigInt) {
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::I64Const(0));
            self.instr(Instruction::I64Ne);
        } else if matches!(ty, IrType::Null | IrType::Undefined | IrType::Void) {
            self.instr(Instruction::I32Const(0));
        } else {
            self.instr(Instruction::LocalGet(local));
            self.instr(Instruction::I32Const(0));
            self.instr(Instruction::I32Ne);
        }
    }

    fn emit_typeof(&mut self, expr: &IrExpr) -> CompilerResult<()> {
        if let IrType::Union(vs) = &expr.ty {
            if let UnionRepr::TaggedBox(variants) = IrType::union_repr(vs) {
                let ptr = self.alloc_temp(ValType::I32);
                let tag = self.alloc_temp(ValType::I32);
                let res = self.alloc_temp(ValType::I32);
                self.emit_expr_value(expr)?;
                self.instr(Instruction::LocalTee(ptr));
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(ptr));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(tag));
                for (i, v) in variants.iter().enumerate() {
                    let s = self.ctx.intern_string(static_typeof_name(v));
                    self.instr(Instruction::LocalGet(tag));
                    self.instr(Instruction::I32Const(i as i32));
                    self.instr(Instruction::I32Eq);
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::I32Const(s as i32));
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                }
                self.instr(Instruction::Else);
                let undef = self.ctx.intern_string("undefined");
                self.instr(Instruction::I32Const(undef as i32));
                self.instr(Instruction::LocalSet(res));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::LocalGet(res));
                return Ok(());
            }
        }
        if self.emit_expr(expr)? {
            self.instr(Instruction::Drop);
        }
        let s = self.ctx.intern_string(static_typeof_name(&expr.ty));
        self.instr(Instruction::I32Const(s as i32));
        Ok(())
    }

    fn emit_box_top_of_stack(&mut self, val_ty: &IrType, tag: u32) {
        let vt = val_ty.wasm_storage_type();
        let val = self.alloc_temp(vt);
        let ptr = self.alloc_temp(ValType::I32);
        self.instr(Instruction::LocalSet(val));
        self.instr(Instruction::I32Const(16));
        self.instr(Instruction::Call(self.ctx.fn_alloc));
        self.instr(Instruction::LocalTee(ptr));
        self.instr(Instruction::I32Const(tag as i32));
        self.instr(Instruction::I32Store(mem(0, 2)));
        self.instr(Instruction::LocalGet(ptr));
        self.instr(Instruction::LocalGet(val));
        match vt {
            ValType::F64 => self.instr(Instruction::F64Store(mem(8, 3))),
            ValType::I64 => self.instr(Instruction::I64Store(mem(8, 3))),
            _ => self.instr(Instruction::I32Store(mem(8, 2))),
        }
        self.instr(Instruction::LocalGet(ptr));
    }

    fn emit_as_f64(&mut self, expr: &IrExpr) -> CompilerResult<()> {
        self.emit_expr_value(expr)?;
        match expr.ty.wasm_storage_type() {
            ValType::F64 => {}
            ValType::I64 => self.instr(Instruction::F64ConvertI64S),
            _ => self.instr(Instruction::F64ConvertI32S),
        }
        Ok(())
    }

    fn emit_index_i32(&mut self, expr: &IrExpr) -> CompilerResult<()> {
        self.emit_expr_value(expr)?;
        match expr.ty.wasm_storage_type() {
            ValType::F64 => self.instr(Instruction::I32TruncSatF64S),
            ValType::I64 => self.instr(Instruction::I32WrapI64),
            _ => {}
        }
        Ok(())
    }

    fn emit_load_for_type(&mut self, ty: &IrType, offset: u32) {
        match ty.wasm_storage_type() {
            ValType::F64 => self.instr(Instruction::F64Load(mem(offset as u64, 3))),
            ValType::I64 => self.instr(Instruction::I64Load(mem(offset as u64, 3))),
            _ => self.instr(Instruction::I32Load(mem(offset as u64, 2))),
        }
    }

    fn emit_store_for_type(&mut self, ty: &IrType, offset: u32) {
        match ty.wasm_storage_type() {
            ValType::F64 => self.instr(Instruction::F64Store(mem(offset as u64, 3))),
            ValType::I64 => self.instr(Instruction::I64Store(mem(offset as u64, 3))),
            _ => self.instr(Instruction::I32Store(mem(offset as u64, 2))),
        }
    }

    fn emit_local_to_string(&mut self, local: u32, ty: &IrType) -> CompilerResult<()> {
        match ty {
            IrType::String
            | IrType::Literal(LiteralType::String(_))
            | IrType::Enum(_, EnumKind::String) => {
                self.instr(Instruction::LocalGet(local));
            }
            IrType::Number
            | IrType::Literal(LiteralType::Number(_))
            | IrType::Enum(_, EnumKind::Numeric) => {
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::Call(self.ctx.fn_f64_to_str));
            }
            IrType::BigInt => {
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::Call(self.ctx.fn_i64_to_str));
            }
            IrType::Int32 => {
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::I64ExtendI32S);
                self.instr(Instruction::Call(self.ctx.fn_i64_to_str));
            }
            IrType::Boolean | IrType::Literal(LiteralType::Boolean(_)) => {
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                self.instr(Instruction::I32Const(self.ctx.str_true as i32));
                self.instr(Instruction::Else);
                self.instr(Instruction::I32Const(self.ctx.str_false as i32));
                self.instr(Instruction::End);
            }
            IrType::Null => {
                self.instr(Instruction::I32Const(self.ctx.str_null as i32));
            }
            IrType::Undefined | IrType::Void => {
                self.instr(Instruction::I32Const(self.ctx.str_undefined as i32));
            }
            IrType::Union(vs) => match IrType::union_repr(vs) {
                UnionRepr::UnboxedNumber => {
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::Call(self.ctx.fn_f64_to_str));
                }
                UnionRepr::UnboxedString => {
                    self.instr(Instruction::LocalGet(local));
                }
                UnionRepr::UnboxedBoolean => {
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                    self.instr(Instruction::I32Const(self.ctx.str_true as i32));
                    self.instr(Instruction::Else);
                    self.instr(Instruction::I32Const(self.ctx.str_false as i32));
                    self.instr(Instruction::End);
                }
                UnionRepr::NullablePtr(inner) => {
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                    self.block_depth += 1;
                    self.emit_local_to_string(local, &inner)?;
                    self.instr(Instruction::Else);
                    let null_str = if vs.contains(&IrType::Null) {
                        self.ctx.str_null
                    } else {
                        self.ctx.str_undefined
                    };
                    self.instr(Instruction::I32Const(null_str as i32));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                }
                UnionRepr::TaggedBox(variants) => {
                    let tag = self.alloc_temp(ValType::I32);
                    let res = self.alloc_temp(ValType::I32);
                    self.instr(Instruction::I32Const(self.ctx.str_undefined as i32));
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::I32Load(mem(0, 2)));
                    self.instr(Instruction::LocalSet(tag));
                    for (idx, v) in variants.iter().enumerate() {
                        self.instr(Instruction::LocalGet(tag));
                        self.instr(Instruction::I32Const(idx as i32));
                        self.instr(Instruction::I32Eq);
                        self.instr(Instruction::If(BlockType::Empty));
                        self.block_depth += 1;
                        let payload = self.alloc_temp(v.wasm_storage_type());
                        self.instr(Instruction::LocalGet(local));
                        self.emit_load_for_type(v, 8);
                        self.instr(Instruction::LocalSet(payload));
                        self.emit_local_to_string(payload, v)?;
                        self.instr(Instruction::LocalSet(res));
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                    }
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                    self.instr(Instruction::LocalGet(res));
                }
            },
            IrType::Array(_) | IrType::Object(_) | IrType::Tuple(_) | IrType::Class(_) => {
                self.emit_local_json_stringify(local, ty)?;
            }
            _ => {
                let s = self.ctx.intern_string("[function]");
                self.instr(Instruction::I32Const(s as i32));
            }
        }
        Ok(())
    }

    fn emit_local_json_stringify(&mut self, local: u32, ty: &IrType) -> CompilerResult<()> {
        match ty {
            IrType::String
            | IrType::Literal(LiteralType::String(_))
            | IrType::Enum(_, EnumKind::String) => {
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::Call(self.ctx.fn_json_escape_str));
            }
            IrType::Number
            | IrType::Literal(LiteralType::Number(_))
            | IrType::Enum(_, EnumKind::Numeric)
            | IrType::BigInt
            | IrType::Int32
            | IrType::Boolean
            | IrType::Literal(LiteralType::Boolean(_))
            | IrType::Null => {
                self.emit_local_to_string(local, ty)?;
            }
            IrType::Undefined | IrType::Void => {
                self.instr(Instruction::I32Const(self.ctx.str_null as i32));
            }
            IrType::Array(elem_ty) => {
                let (esize, _) = elem_ty.mem_size_align();
                let len = self.alloc_temp(ValType::I32);
                let data = self.alloc_temp(ValType::I32);
                let i = self.alloc_temp(ValType::I32);
                let out = self.alloc_temp(ValType::I32);
                let el = self.alloc_temp(elem_ty.wasm_storage_type());

                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::I32Load(mem(0, 2)));
                self.instr(Instruction::LocalSet(len));
                self.instr(Instruction::LocalGet(local));
                self.instr(Instruction::I32Load(mem(8, 2)));
                self.instr(Instruction::LocalSet(data));
                self.instr(Instruction::I32Const(self.ctx.str_lbracket as i32));
                self.instr(Instruction::LocalSet(out));

                self.instr(Instruction::Block(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::Loop(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::LocalGet(len));
                self.instr(Instruction::I32GeU);
                self.instr(Instruction::BrIf(1));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::If(BlockType::Empty));
                self.block_depth += 1;
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Const(self.ctx.str_comma as i32));
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
                self.instr(Instruction::LocalSet(out));
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(data));
                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(esize as i32));
                self.instr(Instruction::I32Mul);
                self.instr(Instruction::I32Add);
                self.emit_load_for_type(elem_ty, 0);
                self.instr(Instruction::LocalSet(el));

                self.instr(Instruction::LocalGet(out));
                self.emit_local_json_stringify(el, elem_ty)?;
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
                self.instr(Instruction::LocalSet(out));

                self.instr(Instruction::LocalGet(i));
                self.instr(Instruction::I32Const(1));
                self.instr(Instruction::I32Add);
                self.instr(Instruction::LocalSet(i));
                self.instr(Instruction::Br(0));
                self.instr(Instruction::End);
                self.block_depth -= 1;
                self.instr(Instruction::End);
                self.block_depth -= 1;

                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Const(self.ctx.str_rbracket as i32));
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
            }
            IrType::Tuple(elems) => {
                let layout = IrType::tuple_layout(elems);
                let out = self.alloc_temp(ValType::I32);
                self.instr(Instruction::I32Const(self.ctx.str_lbracket as i32));
                self.instr(Instruction::LocalSet(out));
                for (i, fl) in layout.fields.iter().enumerate() {
                    if i > 0 {
                        self.instr(Instruction::LocalGet(out));
                        self.instr(Instruction::I32Const(self.ctx.str_comma as i32));
                        self.instr(Instruction::Call(self.ctx.fn_str_concat));
                        self.instr(Instruction::LocalSet(out));
                    }
                    let el = self.alloc_temp(fl.ty.wasm_storage_type());
                    self.instr(Instruction::LocalGet(local));
                    self.emit_load_for_type(&fl.ty, fl.offset);
                    self.instr(Instruction::LocalSet(el));
                    self.instr(Instruction::LocalGet(out));
                    self.emit_local_json_stringify(el, &fl.ty)?;
                    self.instr(Instruction::Call(self.ctx.fn_str_concat));
                    self.instr(Instruction::LocalSet(out));
                }
                self.instr(Instruction::LocalGet(out));
                self.instr(Instruction::I32Const(self.ctx.str_rbracket as i32));
                self.instr(Instruction::Call(self.ctx.fn_str_concat));
            }
            IrType::Object(obj) => {
                let layout = obj.layout();
                self.emit_struct_json_stringify(local, &layout.fields)?;
            }
            IrType::Class(cid) => {
                let fields = self.ctx.program.classes[*cid].fields.clone();
                self.emit_struct_json_stringify(local, &fields)?;
            }
            IrType::Union(vs) => match IrType::union_repr(vs) {
                UnionRepr::UnboxedNumber => self.emit_local_to_string(local, &IrType::Number)?,
                UnionRepr::UnboxedString => self.emit_local_json_stringify(local, &IrType::String)?,
                UnionRepr::UnboxedBoolean => self.emit_local_to_string(local, &IrType::Boolean)?,
                UnionRepr::NullablePtr(inner) => {
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::If(BlockType::Result(ValType::I32)));
                    self.block_depth += 1;
                    self.emit_local_json_stringify(local, &inner)?;
                    self.instr(Instruction::Else);
                    self.instr(Instruction::I32Const(self.ctx.str_null as i32));
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                }
                UnionRepr::TaggedBox(variants) => {
                    let tag = self.alloc_temp(ValType::I32);
                    let res = self.alloc_temp(ValType::I32);
                    self.instr(Instruction::I32Const(self.ctx.str_null as i32));
                    self.instr(Instruction::LocalSet(res));
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::If(BlockType::Empty));
                    self.block_depth += 1;
                    self.instr(Instruction::LocalGet(local));
                    self.instr(Instruction::I32Load(mem(0, 2)));
                    self.instr(Instruction::LocalSet(tag));
                    for (idx, v) in variants.iter().enumerate() {
                        self.instr(Instruction::LocalGet(tag));
                        self.instr(Instruction::I32Const(idx as i32));
                        self.instr(Instruction::I32Eq);
                        self.instr(Instruction::If(BlockType::Empty));
                        self.block_depth += 1;
                        let payload = self.alloc_temp(v.wasm_storage_type());
                        self.instr(Instruction::LocalGet(local));
                        self.emit_load_for_type(v, 8);
                        self.instr(Instruction::LocalSet(payload));
                        self.emit_local_json_stringify(payload, v)?;
                        self.instr(Instruction::LocalSet(res));
                        self.instr(Instruction::End);
                        self.block_depth -= 1;
                    }
                    self.instr(Instruction::End);
                    self.block_depth -= 1;
                    self.instr(Instruction::LocalGet(res));
                }
            },
            _ => {
                self.instr(Instruction::I32Const(self.ctx.str_null as i32));
            }
        }
        Ok(())
    }

    fn emit_struct_json_stringify(
        &mut self,
        local: u32,
        fields: &[crate::types::FieldLayout],
    ) -> CompilerResult<()> {
        let out = self.alloc_temp(ValType::I32);
        self.instr(Instruction::I32Const(self.ctx.str_lbrace as i32));
        self.instr(Instruction::LocalSet(out));
        for (i, fl) in fields.iter().enumerate() {
            let prefix = if i > 0 {
                format!(",\"{}\":", fl.name)
            } else {
                format!("\"{}\":", fl.name)
            };
            let p_ptr = self.ctx.intern_string(&prefix);
            self.instr(Instruction::LocalGet(out));
            self.instr(Instruction::I32Const(p_ptr as i32));
            self.instr(Instruction::Call(self.ctx.fn_str_concat));
            let val = self.alloc_temp(fl.ty.wasm_storage_type());
            self.instr(Instruction::LocalGet(local));
            self.emit_load_for_type(&fl.ty, fl.offset);
            self.instr(Instruction::LocalSet(val));
            self.emit_local_json_stringify(val, &fl.ty)?;
            self.instr(Instruction::Call(self.ctx.fn_str_concat));
            self.instr(Instruction::LocalSet(out));
        }
        self.instr(Instruction::LocalGet(out));
        self.instr(Instruction::I32Const(self.ctx.str_rbrace as i32));
        self.instr(Instruction::Call(self.ctx.fn_str_concat));
        Ok(())
    }
}

fn static_typeof_name(ty: &IrType) -> &'static str {
    match ty {
        IrType::Number
        | IrType::Literal(LiteralType::Number(_))
        | IrType::Enum(_, EnumKind::Numeric)
        | IrType::Int32 => "number",
        IrType::BigInt => "bigint",
        IrType::Boolean | IrType::Literal(LiteralType::Boolean(_)) => "boolean",
        IrType::String
        | IrType::Literal(LiteralType::String(_))
        | IrType::Enum(_, EnumKind::String) => "string",
        IrType::Undefined | IrType::Void => "undefined",
        IrType::Function(_) => "function",
        _ => "object",
    }
}

fn mem(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        memory_index: 0,
    }
}

fn emit_memcpy(f: &mut Function, dst: u32, src: u32, len: u32, idx: u32) {
    emit_memcpy_offset(f, dst, 0, src, 0, len, idx);
}

fn emit_memcpy_offset(
    f: &mut Function,
    dst: u32,
    dst_off: u64,
    src: u32,
    src_off: u64,
    len: u32,
    idx: u32,
) {
    f.instruction(&Instruction::I32Const(0));
    f.instruction(&Instruction::LocalSet(idx));
    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(idx));
    f.instruction(&Instruction::LocalGet(len));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::BrIf(1));
    f.instruction(&Instruction::LocalGet(dst));
    f.instruction(&Instruction::LocalGet(idx));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(src));
    f.instruction(&Instruction::LocalGet(idx));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::I32Load8U(mem(src_off, 0)));
    f.instruction(&Instruction::I32Store8(mem(dst_off, 0)));
    f.instruction(&Instruction::LocalGet(idx));
    f.instruction(&Instruction::I32Const(1));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(idx));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::IrProgram;

    #[test]
    fn alloc_overflow_traps_and_cabi_realloc_honors_alignment() {
        let prog = IrProgram {
            globals: vec![],
            classes: vec![],
            functions: vec![],
            init_stmts: vec![],
            main_func: None,
            exports: vec![],
            wasi_usage: Default::default(),
        };
        let wasm = compile_ir_to_wasm(&prog).unwrap();
        wasmparser::Validator::new()
            .validate_all(&wasm)
            .expect("generated core Wasm must validate cleanly");

        let engine = wasmtime::Engine::default();
        let module = wasmtime::Module::new(&engine, &wasm).unwrap();
        let mut store = wasmtime::Store::new(&engine, ());
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let realloc = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&mut store, "cabi_realloc")
            .unwrap();

        // 1. Honor 16-byte and 64-byte alignment
        let p1 = realloc.call(&mut store, (0, 0, 8, 8)).unwrap();
        assert_eq!(p1 % 8, 0);
        let p2 = realloc.call(&mut store, (0, 0, 16, 16)).unwrap();
        assert_eq!(p2 % 16, 0, "expected 16-byte aligned ptr, got {p2}");
        let p3 = realloc.call(&mut store, (0, 0, 64, 32)).unwrap();
        assert_eq!(p3 % 64, 0, "expected 64-byte aligned ptr, got {p3}");

        // 2. Non-power-of-two or zero alignment must trap
        assert!(realloc.call(&mut store, (0, 0, 0, 16)).is_err());
        assert!(realloc.call(&mut store, (0, 0, 3, 16)).is_err());

        // 3. Overflow / negative size must trap instead of wrapping around
        assert!(realloc.call(&mut store, (0, 0, 8, -1)).is_err());
        assert!(realloc.call(&mut store, (0, 0, 8, i32::MIN)).is_err());
        assert!(realloc.call(&mut store, (0, 0, 8, 0x7FFF_FFFF)).is_err());
    }
}
