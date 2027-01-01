//! Pure-Wasm runtime helpers for Inbound/Outbound HTTP (with streaming bodies, headers, query),
//! Inbound/Outbound WebSockets, RFC-8259 JSON encode/decode, and URL/Form encode/decode.
//!
//! Included as a submodule of `codegen.rs` so it shares `CodegenCtx` directly while keeping
//! `codegen.rs` cleanly organized.

use super::{mem, CodegenCtx};
use crate::ir::{HttpHandlerSpec, HttpParamMode, WsHandlerSpec};
use wasm_encoder::{BlockType, Function, Instruction, ValType};

/// Emits hex digit (`0`..`9`, `A`..`F`) for nibble on top of stack (`i32` -> `i32`).
fn emit_hex_nibble(f: &mut Function, scratch_local: u32) {
    f.instruction(&Instruction::LocalTee(scratch_local));
    f.instruction(&Instruction::I32Const(10));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
    f.instruction(&Instruction::LocalGet(scratch_local));
    f.instruction(&Instruction::I32Const(b'0' as i32));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::Else);
    f.instruction(&Instruction::LocalGet(scratch_local));
    f.instruction(&Instruction::I32Const((b'A' - 10) as i32));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::End);
}

/// Emits ASCII hex char -> 0..15 or -1 if invalid (`c_local` -> `out_local`).
fn emit_parse_hex_byte(f: &mut Function, c_local: u32, out_local: u32) {
    f.instruction(&Instruction::I32Const(-1));
    f.instruction(&Instruction::LocalSet(out_local));
    // '0'..'9'
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'0' as i32));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'9' as i32));
    f.instruction(&Instruction::I32LeU);
    f.instruction(&Instruction::I32And);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'0' as i32));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(out_local));
    f.instruction(&Instruction::End);
    // 'a'..'f'
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'a' as i32));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'f' as i32));
    f.instruction(&Instruction::I32LeU);
    f.instruction(&Instruction::I32And);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const((b'a' - 10) as i32));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(out_local));
    f.instruction(&Instruction::End);
    // 'A'..'F'
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'A' as i32));
    f.instruction(&Instruction::I32GeU);
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const(b'F' as i32));
    f.instruction(&Instruction::I32LeU);
    f.instruction(&Instruction::I32And);
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(c_local));
    f.instruction(&Instruction::I32Const((b'A' - 10) as i32));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(out_local));
    f.instruction(&Instruction::End);
}

/// Emits boxing of raw `(src_ptr_local, len_local)` into a Solid `[len: u32, bytes...]` string
/// stored in `dst_local`.
fn emit_box_raw_bytes(
    f: &mut Function,
    fn_alloc: u32,
    src_ptr_local: u32,
    len_local: u32,
    dst_local: u32,
) {
    f.instruction(&Instruction::LocalGet(len_local));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::Call(fn_alloc));
    f.instruction(&Instruction::LocalTee(dst_local));
    f.instruction(&Instruction::LocalGet(len_local));
    f.instruction(&Instruction::I32Store(mem(0, 2)));
    f.instruction(&Instruction::LocalGet(len_local));
    f.instruction(&Instruction::If(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(dst_local));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalGet(src_ptr_local));
    f.instruction(&Instruction::LocalGet(len_local));
    f.instruction(&Instruction::MemoryCopy {
        src_mem: 0,
        dst_mem: 0,
    });
    f.instruction(&Instruction::End);
}

/// Emits writing `str_local` into `stream_local` in <=4096-byte chunks via
/// `wasi:io/streams@0.2.0#[method]output-stream.blocking-write-and-flush` WITHOUT dropping stream.
fn emit_write_stream_keep_open(
    f: &mut Function,
    write_flush: u32,
    drop_error: Option<u32>,
    stream_local: u32,
    str_local: u32,
    scratch_local: u32,
    rem_local: u32,
    cur_local: u32,
    chunk_local: u32,
) {
    f.instruction(&Instruction::LocalGet(str_local));
    f.instruction(&Instruction::I32Load(mem(0, 2)));
    f.instruction(&Instruction::LocalSet(rem_local));
    f.instruction(&Instruction::LocalGet(str_local));
    f.instruction(&Instruction::I32Const(4));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(cur_local));

    f.instruction(&Instruction::Block(BlockType::Empty));
    f.instruction(&Instruction::Loop(BlockType::Empty));
    f.instruction(&Instruction::LocalGet(rem_local));
    f.instruction(&Instruction::I32Eqz);
    f.instruction(&Instruction::BrIf(1));

    // chunk = min(rem, 4096)
    f.instruction(&Instruction::LocalGet(rem_local));
    f.instruction(&Instruction::I32Const(4096));
    f.instruction(&Instruction::LocalGet(rem_local));
    f.instruction(&Instruction::I32Const(4096));
    f.instruction(&Instruction::I32LtU);
    f.instruction(&Instruction::Select);
    f.instruction(&Instruction::LocalSet(chunk_local));

    f.instruction(&Instruction::LocalGet(stream_local));
    f.instruction(&Instruction::LocalGet(cur_local));
    f.instruction(&Instruction::LocalGet(chunk_local));
    f.instruction(&Instruction::LocalGet(scratch_local));
    f.instruction(&Instruction::Call(write_flush));

    // If result is Err (tag == 1), drop error handle if last-operation-failed (sub-tag == 0) and stop.
    f.instruction(&Instruction::LocalGet(scratch_local));
    f.instruction(&Instruction::I32Load8U(mem(0, 0)));
    f.instruction(&Instruction::If(BlockType::Empty));
    if let Some(drop_err) = drop_error {
        f.instruction(&Instruction::LocalGet(scratch_local));
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(scratch_local));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::Call(drop_err));
        f.instruction(&Instruction::End);
    }
    f.instruction(&Instruction::Br(2));
    f.instruction(&Instruction::End);

    f.instruction(&Instruction::LocalGet(cur_local));
    f.instruction(&Instruction::LocalGet(chunk_local));
    f.instruction(&Instruction::I32Add);
    f.instruction(&Instruction::LocalSet(cur_local));
    f.instruction(&Instruction::LocalGet(rem_local));
    f.instruction(&Instruction::LocalGet(chunk_local));
    f.instruction(&Instruction::I32Sub);
    f.instruction(&Instruction::LocalSet(rem_local));
    f.instruction(&Instruction::Br(0));
    f.instruction(&Instruction::End);
    f.instruction(&Instruction::End);
}

impl<'a> CodegenCtx<'a> {
    // =========================================================================
    // URL / Form Encode & Decode Pure-Wasm Builtins
    // =========================================================================

    /// `$__url_encode(s_ptr: i32) -> i32`
    pub(super) fn build_fn_url_encode(&self) -> Function {
        // params: 0=s
        // locals: 1=len, 2=out, 3=i, 4=w, 5=b, 6=nib
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Const(0x2000_0000));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // alloc 4 + len * 3
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(5));

        // Check unreserved: A-Z | a-z | 0-9 | '-' | '_' | '.' | '~'
        f.instruction(&Instruction::I32Const(b'A' as i32));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'Z' as i32));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'a' as i32));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'z' as i32));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'0' as i32));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'9' as i32));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'-' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'_' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'.' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'~' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);

        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Else);
        // '%'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'%' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        // high nibble
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32ShrU);
        emit_hex_nibble(&mut f, 6);
        f.instruction(&Instruction::I32Store8(mem(5, 0)));
        // low nibble
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(15));
        f.instruction(&Instruction::I32And);
        emit_hex_nibble(&mut f, 6);
        f.instruction(&Instruction::I32Store8(mem(6, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__url_decode_raw(raw_ptr: i32, raw_len: i32) -> i32`
    pub(super) fn build_fn_url_decode_raw(&self) -> Function {
        // params: 0=raw_ptr, 1=raw_len
        // locals: 2=out, 3=i, 4=w, 5=b, 6=c1, 7=c2, 8=h1, 9=h2
        let mut f = Function::new([(8, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(5));

        f.instruction(&Instruction::I32Const(b'+' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Else);
        // Check '%' with at least 2 following bytes
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(b'%' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(1, 0)));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(2, 0)));
        f.instruction(&Instruction::LocalSet(7));
        emit_parse_hex_byte(&mut f, 6, 8);
        emit_parse_hex_byte(&mut f, 7, 9);
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Shl);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Else);
        // Literal '%'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        // Regular byte
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__form_get_raw(raw_ptr: i32, raw_len: i32, key_str: i32, mode: i32) -> i32`
    /// mode=0: returns decoded value Solid string (`str_empty` if missing)
    /// mode=1: returns 1 if key exists, 0 otherwise
    pub(super) fn build_fn_form_get_raw(&self) -> Function {
        // params: 0=raw_ptr, 1=raw_len, 2=key_str, 3=mode
        // locals: 4=pos, 5=p_end, 6=eq_pos, 7=k, 8=dec_key, 9=b
        let mut f = Function::new([(6, ValType::I32)]);

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        // Find p_end (next '&' or raw_len) and first '=' in [pos..p_end]
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(9));
        f.instruction(&Instruction::I32Const(b'&' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(b'=' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalSet(5)); // p_end

        // Non-empty segment?
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        // k_end = eq_pos >= 0 ? eq_pos : p_end
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::Select);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::Call(self.fn_url_decode_raw));
        f.instruction(&Instruction::LocalSet(8));

        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_str_eq));
        f.instruction(&Instruction::If(BlockType::Empty));
        // Match!
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::Call(self.fn_url_decode_raw));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // pos = p_end + 1
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Not found
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f
    }

    /// `$__form_append(form_str: i32, key_str: i32, val_str: i32) -> i32`
    pub(super) fn build_fn_form_append(&self) -> Function {
        // params: 0=form, 1=key, 2=val
        // locals: 3=pair
        let mut f = Function::new([(1, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_url_encode));
        f.instruction(&Instruction::I32Const(self.str_eq as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_url_encode));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(self.str_amp as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // RFC-8259 JSON Encode / Decode Pure-Wasm Builtins
    // =========================================================================

    /// `$__json_escape_str(s_ptr: i32) -> i32`
    /// Produces a valid quoted RFC-8259 JSON string `"..."`.
    pub(super) fn build_fn_json_escape_str(&self) -> Function {
        // params: 0=s
        // locals: 1=len, 2=out, 3=i, 4=w, 5=b, 6=esc, 7=nib
        let mut f = Function::new([(7, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Const(0x1000_0000));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Unreachable);
        f.instruction(&Instruction::End);

        // alloc 4 + 2 + len * 6
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(6));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Const(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        // opening '"'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(6));
        for &(byte, ch) in &[
            (b'"', b'"'),
            (b'\\', b'\\'),
            (0x08u8, b'b'),
            (0x0Cu8, b'f'),
            (b'\n', b'n'),
            (b'\r', b'r'),
            (b'\t', b't'),
        ] {
            f.instruction(&Instruction::LocalGet(5));
            f.instruction(&Instruction::I32Const(byte as i32));
            f.instruction(&Instruction::I32Eq);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(ch as i32));
            f.instruction(&Instruction::LocalSet(6));
            f.instruction(&Instruction::End);
        }

        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::If(BlockType::Empty));
        // Write \ + esc
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'\\' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Store8(mem(5, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Else);
        // Control char < 0x20 -> \u00XX
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(0x20));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'\\' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'u' as i32));
        f.instruction(&Instruction::I32Store8(mem(5, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'0' as i32));
        f.instruction(&Instruction::I32Store8(mem(6, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'0' as i32));
        f.instruction(&Instruction::I32Store8(mem(7, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32ShrU);
        emit_hex_nibble(&mut f, 7);
        f.instruction(&Instruction::I32Store8(mem(8, 0)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(15));
        f.instruction(&Instruction::I32And);
        emit_hex_nibble(&mut f, 7);
        f.instruction(&Instruction::I32Store8(mem(9, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Else);
        // Plain byte
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // closing '"'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__json_skip_ws(ptr: i32, len: i32, pos: i32) -> i32`
    pub(super) fn build_fn_json_skip_ws(&self) -> Function {
        // params: 0=ptr, 1=len, 2=pos; local 3=b
        let mut f = Function::new([(1, ValType::I32)]);
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__json_skip_val(ptr: i32, len: i32, pos: i32) -> i32` (returns end offset or -1)
    pub(super) fn build_fn_json_skip_val(&self) -> Function {
        // params: 0=ptr, 1=len, 2=pos
        // locals: 3=b, 4=depth, 5=in_str
        let mut f = Function::new([(3, ValType::I32)]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(3));

        // String literal
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::I32Const(b'\\' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(1));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Object or Array
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'[' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(4)); // depth = 1
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(5)); // in_str = 0
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\\' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'[' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'}' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b']' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Primitive token (number, true, false, null)
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::I32Const(b',' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b']' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'}' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__json_unescape(ptr: i32, start: i32, end: i32) -> i32`
    /// Unescapes interior of a JSON string `[start..end)` into a Solid string.
    pub(super) fn build_fn_json_unescape(&self) -> Function {
        // params: 0=ptr, 1=start, 2=end
        // locals: 3=out, 4=i, 5=w, 6=b, 7=cp, 8=k, 9=hc, 10=hv
        let mut f = Function::new([(8, ValType::I32)]);
        // Allocate max(end - start, 0) + 4 (UTF-8 of \uXXXX is <= 3 bytes, always <= 6 source bytes)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(3));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalSet(4)); // i = start

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(6));

        f.instruction(&Instruction::I32Const(b'\\' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(6));

        // \uXXXX -> UTF-8
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(b'u' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(7)); // cp = 0
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(8)); // k = 1..=4
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(9));
        emit_parse_hex_byte(&mut f, 9, 10);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(10));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Shl);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // Encode cp as UTF-8
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(0x80));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(0x800));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0xC0));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(6));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0x80));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(0x3F));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(5, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0xE0));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(12));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0x80));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(6));
        f.instruction(&Instruction::I32ShrU);
        f.instruction(&Instruction::I32Const(0x3F));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(5, 0)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(0x80));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(0x3F));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Store8(mem(6, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Else);
        // Simple escapes
        for &(ch, val) in &[
            (b'n', b'\n'),
            (b'r', b'\r'),
            (b't', b'\t'),
            (b'b', 0x08u8),
            (b'f', 0x0Cu8),
        ] {
            f.instruction(&Instruction::LocalGet(6));
            f.instruction(&Instruction::I32Const(ch as i32));
            f.instruction(&Instruction::I32Eq);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(val as i32));
            f.instruction(&Instruction::LocalSet(6));
            f.instruction(&Instruction::End);
        }
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Store8(mem(4, 0)));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__json_query(json_str: i32, path_str: i32, mode: i32) -> i32`
    /// mode=0: `json_get` (unescaped string or raw value slice; `str_empty` if missing)
    /// mode=1: `json_has` (`1` or `0`)
    /// mode=2: `json_len` (array element count or object key count; `0` otherwise)
    pub(super) fn build_fn_json_query(&self) -> Function {
        // params: 0=json_str, 1=path_str, 2=mode
        // locals:
        //  3=jptr, 4=jlen, 5=cur, 6=pptr, 7=plen, 8=ppos, 9=pend,
        //  10=seg, 11=b, 12=k_end, 13=k_str, 14=found, 15=idx, 16=target_idx, 17=val_end, 18=out
        let mut f = Function::new([(16, ValType::I32)]);

        let emit_not_found = |f: &mut Function, str_empty: u32| {
            f.instruction(&Instruction::LocalGet(2));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::If(BlockType::Result(ValType::I32)));
            f.instruction(&Instruction::I32Const(str_empty as i32));
            f.instruction(&Instruction::Else);
            f.instruction(&Instruction::I32Const(0));
            f.instruction(&Instruction::End);
            f.instruction(&Instruction::Return);
        };

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(7));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);

        // Traverse dotted segments in path_str
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        // Find next '.' or plen
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b'.' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Box segment into Solid string `seg` (local 10)
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(12)); // seg_len
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(13)); // seg_ptr
        emit_box_raw_bytes(&mut f, self.fn_alloc, 13, 12, 10);

        // Advance cur past ws
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(11));

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(14)); // found = 0

        // Case A: JSON Object '{'
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalTee(11));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        // k_end = skip_val(cur) -> position right after closing '"'
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(12));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        // Unescape key [cur+1 .. k_end-1]
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(12));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::Call(self.fn_json_unescape));
        f.instruction(&Instruction::LocalSet(13));
        // Skip ws + ':' + ws
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(12));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b':' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalSet(5));
        // Compare key == seg
        f.instruction(&Instruction::LocalGet(13));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::Call(self.fn_str_eq));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(14));
        f.instruction(&Instruction::Br(2));
        f.instruction(&Instruction::End);
        // Skip value
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b',' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);

        // Case B: JSON Array '['
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'[' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Parse non-negative integer from seg (local 10)
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(16)); // target_idx = 0
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(15)); // i = 0
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(11));
        f.instruction(&Instruction::I32Const(b'0' as i32));
        f.instruction(&Instruction::I32LtU);
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'9' as i32));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::I32Const(10));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'0' as i32));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(16));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(15));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Iterate array elements
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(15)); // idx = 0
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b']' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(14));
        f.instruction(&Instruction::Br(2));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b',' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(15));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);

        // ppos = pend + 1
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Reached target value at `cur`!
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        emit_not_found(&mut f, self.str_empty);
        f.instruction(&Instruction::End);

        // mode == 1 (`json_has`) -> return 1
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // mode == 2 (`json_len`) -> count elements in '[' or keys in '{'
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(15)); // count = 0
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'[' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b']' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(15));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b',' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b':' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(15));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_ws));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b',' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // mode == 0 (`json_get`): extract string (unescaped) or raw slice
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Call(self.fn_json_skip_val));
        f.instruction(&Instruction::LocalTee(17));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(b'"' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::Call(self.fn_json_unescape));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Non-string value: copy raw bytes [cur..val_end]
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(13));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 13, 12, 18);
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__json_set(obj_str: i32, key_str: i32, raw_val_str: i32) -> i32`
    pub(super) fn build_fn_json_set(&self) -> Function {
        // params: 0=obj_str, 1=key_str, 2=raw_val_str
        // locals: 3=entry, 4=len, 5=close_idx, 6=prev_idx, 7=b, 8=prefix
        let mut f = Function::new([(6, ValType::I32)]);

        // entry = escape(key) + ":" + raw_val
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_json_escape_str));
        f.instruction(&Instruction::I32Const(self.str_colon as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(3));

        // Find closing '}' from the end of obj_str
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::LocalSet(5));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(0));
        f.instruction(&Instruction::Br(1));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // If obj_str[close_idx] == '}' and len >= 2:
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'}' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Scan backwards before close_idx to see if preceding non-ws char is '{'
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(7));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(0));
        f.instruction(&Instruction::Br(1));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Non-empty object: prefix = obj_str[0..close_idx]
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 6, 5, 8);
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(self.str_comma as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::I32Const(self.str_rbrace as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Empty or new object: "{" + entry + "}"
        f.instruction(&Instruction::I32Const(self.str_lbrace as i32));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::I32Const(self.str_rbrace as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // Shared HTTP Fields Helper (`fields.get` -> joined Solid string)
    // =========================================================================

    /// `$__http_fields_get(fields_handle: i32, name_str: i32) -> i32`
    pub(super) fn build_fn_http_fields_get(&self) -> Function {
        // params: 0=fields, 1=name_str
        // locals: 2=scratch, 3=list_ptr, 4=list_len, 5=i, 6=out, 7=vptr, 8=vlen, 9=vbox
        let mut f = Function::new([(8, ValType::I32)]);
        let fields_get = self.wasi_http_fields_get.unwrap();

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(fields_get));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(self.str_comma_space as i32));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(7));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(8));

        emit_box_raw_bytes(&mut f, self.fn_alloc, 7, 8, 9);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(6));

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // Inbound HTTP Request / Response / Streaming Helpers
    // =========================================================================

    /// `$__http_req_path() -> i32` (path without `?query`)
    pub(super) fn build_fn_http_req_path(&self) -> Function {
        // locals: 0=pq, 1=len, 2=i, 3=src, 4=out
        let mut f = Function::new([(5, ValType::I32)]);
        f.instruction(&Instruction::GlobalGet(
            self.http_req_path_query_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(1));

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
        f.instruction(&Instruction::I32Const(b'?' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 3, 2, 4);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_req_query_raw() -> i32` (query string after `?`, or `""`)
    pub(super) fn build_fn_http_req_query_raw(&self) -> Function {
        // locals: 0=pq, 1=len, 2=i, 3=qptr, 4=qlen, 5=out
        let mut f = Function::new([(6, ValType::I32)]);
        f.instruction(&Instruction::GlobalGet(
            self.http_req_path_query_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(1));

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
        f.instruction(&Instruction::I32Const(b'?' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(4));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 3, 4, 5);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_req_query_get(key_str: i32) -> i32`
    pub(super) fn build_fn_http_req_query_get(&self) -> Function {
        // params: 0=key_str; local 1=q_str
        let mut f = Function::new([(1, ValType::I32)]);
        f.instruction(&Instruction::Call(self.fn_http_req_query_raw.unwrap()));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_form_get_raw));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_req_header(name_str: i32) -> i32`
    pub(super) fn build_fn_http_req_header(&self) -> Function {
        // params: 0=name_str; locals: 1=req, 2=hdrs, 3=res
        let mut f = Function::new([(3, ValType::I32)]);
        f.instruction(&Instruction::GlobalGet(self.http_req_handle_global.unwrap()));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.wasi_http_req_headers.unwrap()));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Call(self.fn_http_fields_get.unwrap()));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_http_drop_fields.unwrap()));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_req_body_read(max_bytes: i32) -> i32`
    pub(super) fn build_fn_http_req_body_read(&self) -> Function {
        // params: 0=max_bytes
        // locals: 1=scratch, 2=stream, 3=body, 4=ptr, 5=len, 6=out
        let mut f = Function::new([(6, ValType::I32)]);
        let req_g = self.http_req_handle_global.unwrap();
        let body_g = self.http_req_body_handle_global.unwrap();
        let stream_g = self.http_req_stream_handle_global.unwrap();
        let eof_g = self.http_req_body_eof_global.unwrap();

        f.instruction(&Instruction::GlobalGet(eof_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Clamp max_bytes to [1..=1_048_576], default 16384 if <= 0
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(16384));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1_048_576));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1_048_576));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(1));

        // Lazily open body -> input-stream
        f.instruction(&Instruction::GlobalGet(stream_g));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(req_g));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(req_g));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.wasi_http_req_consume.unwrap()));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::GlobalSet(body_g));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_incoming_body_stream.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(body_g));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::GlobalSet(stream_g));
        f.instruction(&Instruction::End);

        // blocking-read(stream, max_bytes as u64, scratch)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64ExtendI32U);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.wasi_in_blocking_read.unwrap()));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        // Err(stream-error) -> drop error handle if last-operation-failed, drop stream & body, mark EOF
        if let Some(drop_err) = self.wasi_drop_io_error {
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I32Load8U(mem(4, 0)));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I32Load(mem(8, 2)));
            f.instruction(&Instruction::Call(drop_err));
            f.instruction(&Instruction::End);
        }
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_drop_in_stream.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(stream_g));
        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(body_g));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Ok(list<u8>)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(5));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 4, 5, 6);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_req_body_all() -> i32` (reads remaining request body and caches it)
    pub(super) fn build_fn_http_req_body_all(&self) -> Function {
        // locals: 0=acc, 1=chunk
        let mut f = Function::new([(2, ValType::I32)]);
        let cache_g = self.http_req_body_cache_global.unwrap();

        f.instruction(&Instruction::GlobalGet(cache_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(cache_g));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::I32Const(16384));
        f.instruction(&Instruction::Call(self.fn_http_req_body_read.unwrap()));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::GlobalSet(cache_g));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_resp_set_status(code: i32)`
    pub(super) fn build_fn_http_resp_set_status(&self) -> Function {
        let mut f = Function::new([]);
        f.instruction(&Instruction::GlobalGet(self.http_resp_sent_global.unwrap()));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(100));
        f.instruction(&Instruction::I32GeS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(599));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_status_global.unwrap(),
        ));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_resp_set_header(name_str: i32, val_str: i32, append: i32)`
    pub(super) fn build_fn_http_resp_set_header(&self) -> Function {
        // params: 0=name, 1=val, 2=append
        // locals: 3=hdrs, 4=scratch
        let mut f = Function::new([(2, ValType::I32)]);
        f.instruction(&Instruction::GlobalGet(self.http_resp_sent_global.unwrap()));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(
            self.http_resp_headers_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(4));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::If(BlockType::Empty));
        // fields.append(hdrs, name+4, name_len, val+4, val_len, scratch)
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.wasi_http_fields_append.unwrap()));
        f.instruction(&Instruction::Else);
        // fields.set(hdrs, name+4, name_len, vals_ptr=scratch, vals_len=1, retptr=scratch+16)
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Store(mem(4, 2)));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::Call(self.wasi_http_fields_set.unwrap()));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_resp_flush(default_ct_str: i32)`
    /// Sends status + headers via `response-outparam.set` once and opens the response output stream.
    pub(super) fn build_fn_http_resp_flush(&self) -> Function {
        // params: 0=default_ct_str (0 -> use text/plain; charset=utf-8)
        // locals: 1=scratch, 2=hdrs, 3=resp, 4=body, 5=stream, 6=ct
        let mut f = Function::new([(6, ValType::I32)]);
        let sent_g = self.http_resp_sent_global.unwrap();
        let hdrs_g = self.http_resp_headers_global.unwrap();
        let status_g = self.http_resp_status_global.unwrap();
        let outp_g = self.http_resp_outparam_global.unwrap();
        let body_g = self.http_resp_body_global.unwrap();
        let stream_g = self.http_resp_stream_global.unwrap();

        f.instruction(&Instruction::GlobalGet(sent_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(sent_g));

        f.instruction(&Instruction::I32Const(64));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(1));

        f.instruction(&Instruction::GlobalGet(hdrs_g));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(hdrs_g));

        // Add default Content-Type only if user did not explicitly set one
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const((self.str_hdr_ct + 4) as i32));
        f.instruction(&Instruction::I32Const(12));
        f.instruction(&Instruction::Call(self.wasi_http_fields_has.unwrap()));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(self.str_ct_text as i32));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Select);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const((self.str_hdr_ct + 4) as i32));
        f.instruction(&Instruction::I32Const(12));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.wasi_http_fields_append.unwrap()));
        f.instruction(&Instruction::End);

        // Construct OutgoingResponse (consumes hdrs)
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_resp_new.unwrap(),
        ));
        f.instruction(&Instruction::LocalSet(3));

        // Set status if != 200
        f.instruction(&Instruction::GlobalGet(status_g));
        f.instruction(&Instruction::I32Const(200));
        f.instruction(&Instruction::I32Ne);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::GlobalGet(status_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_resp_set_status.unwrap(),
        ));
        f.instruction(&Instruction::Drop);
        f.instruction(&Instruction::End);

        // Take outgoing-body handle
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_resp_body.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(4));
        f.instruction(&Instruction::GlobalSet(body_g));

        // Send response immediately via response-outparam.set (enables streaming!)
        f.instruction(&Instruction::GlobalGet(outp_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I64Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(
            self.wasi_http_response_outparam_set.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(outp_g));

        // Open output-stream on outgoing-body
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_body_write.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(5));
        f.instruction(&Instruction::GlobalSet(stream_g));

        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_resp_write(chunk_str: i32)`
    pub(super) fn build_fn_http_resp_write(&self) -> Function {
        // params: 0=chunk_str
        // locals: 1=stream, 2=scratch, 3=rem, 4=cur, 5=chunk
        let mut f = Function::new([(5, ValType::I32)]);
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_http_resp_flush.unwrap()));

        f.instruction(&Instruction::GlobalGet(
            self.http_resp_stream_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        emit_write_stream_keep_open(
            &mut f,
            self.wasi_write_flush.unwrap(),
            self.wasi_drop_io_error,
            1,
            0,
            2,
            3,
            4,
            5,
        );

        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_resp_write_form_field(key_str: i32, val_str: i32)`
    pub(super) fn build_fn_http_resp_write_form_field(&self) -> Function {
        // params: 0=key_str, 1=val_str
        // locals: 2=pair
        let mut f = Function::new([(1, ValType::I32)]);
        let form_started_g = self.http_resp_form_started_global.unwrap();

        // Set default Content-Type to application/x-www-form-urlencoded if not sent yet
        f.instruction(&Instruction::I32Const(self.str_ct_form as i32));
        f.instruction(&Instruction::Call(self.fn_http_resp_flush.unwrap()));

        f.instruction(&Instruction::GlobalGet(form_started_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_amp as i32));
        f.instruction(&Instruction::Call(self.fn_http_resp_write.unwrap()));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(form_started_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_form_append));
        f.instruction(&Instruction::LocalSet(2));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.fn_http_resp_write.unwrap()));

        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // Outbound HTTP Client Helpers (`wasi:http/outgoing-handler@0.2.0`)
    // =========================================================================

    /// `$__http_fetch_close()`
    pub(super) fn build_fn_http_fetch_close(&self) -> Function {
        let mut f = Function::new([]);
        let stream_g = self.http_client_stream_global.unwrap();
        let body_g = self.http_client_body_global.unwrap();
        let resp_g = self.http_client_resp_global.unwrap();
        let eof_g = self.http_client_eof_global.unwrap();
        let cache_g = self.http_client_body_cache_global.unwrap();

        f.instruction(&Instruction::GlobalGet(stream_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(stream_g));
        f.instruction(&Instruction::Call(self.wasi_drop_in_stream.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(stream_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(body_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(resp_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(resp_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_resp.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(resp_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(cache_g));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_fetch_open(method_str, url_str, headers_str, body_str) -> i32` (HTTP status or 0)
    pub(super) fn build_fn_http_fetch_open(&self) -> Function {
        // params: 0=method_str, 1=url_str, 2=headers_str, 3=body_str
        // locals:
        //  4=scratch, 5=ulen, 6=scheme_disc, 7=host_start, 8=slash_pos,
        //  9=auth_ptr, 10=auth_len, 11=pq_ptr, 12=pq_len, 13=hdrs,
        //  14=hpos, 15=hlen, 16=line_end, 17=colon_pos, 18=vstart, 19=vend,
        //  20=req, 21=m_disc, 22=out_body, 23=out_stream, 24=rem, 25=cur, 26=chunk,
        //  27=future, 28=pollable, 29=resp, 30=status, 31=b
        let mut f = Function::new([(28, ValType::I32)]);
        let status_g = self.http_client_status_global.unwrap();
        let resp_g = self.http_client_resp_global.unwrap();
        let eof_g = self.http_client_eof_global.unwrap();
        let cache_g = self.http_client_body_cache_global.unwrap();

        // Close any previous open fetch response
        f.instruction(&Instruction::Call(self.fn_http_fetch_close.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(status_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(cache_g));

        // 128-byte 8-byte-aligned scratch buffer
        f.instruction(&Instruction::I32Const(128));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(4));

        // Parse URL scheme: "https://" (disc=1, host_start=8) or "http://" (disc=0, host_start=7)
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::LocalSet(6));

        // Check startsWith("https://")
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(self.str_https_prefix as i32));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_str_starts_ends));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(8));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(self.str_http_prefix as i32));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_str_starts_ends));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::I32Const(7));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Invalid URL scheme -> return 0
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Find slash_pos ('/' or '?' or ulen)
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(31));
        f.instruction(&Instruction::I32Const(b'/' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(31));
        f.instruction(&Instruction::I32Const(b'?' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(8));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // authority = url[host_start .. slash_pos]
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalTee(10));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // path_with_query: if slash_pos == ulen -> "/", else if url[slash_pos] == '?' -> "/" + rest, else rest
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const((self.str_slash + 4) as i32));
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::I32Const(b'?' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        // prepend '/'
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(12));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalTee(11));
        f.instruction(&Instruction::I32Const(b'/' as i32));
        f.instruction(&Instruction::I32Store8(mem(0, 0)));
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::MemoryCopy {
            src_mem: 0,
            dst_mem: 0,
        });
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(12));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Build HTTP headers (Fields) from newline-delimited "Name: Value\n..."
        f.instruction(&Instruction::Call(self.wasi_http_fields_new.unwrap()));
        f.instruction(&Instruction::LocalSet(13));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalSet(15));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(14));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));

        // Scan line until '\n' or hlen, recording first ':'
        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::LocalSet(16));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::LocalSet(17));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::LocalGet(15));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(31));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(31));
        f.instruction(&Instruction::I32Const(b':' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::LocalSet(17));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(16));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // If colon_pos > hpos: trim value whitespace/CR and call fields.append
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(18)); // vstart
        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::LocalSet(19)); // vend
        // trim trailing '\r' or ' '
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(19));
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(19));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(31));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(31));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(19));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(19));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // trim leading ' ' or '\t'
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::LocalGet(19));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(31));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(31));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(18));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // fields.append(hdrs, k_ptr, k_len, v_ptr, v_len, scratch)
        f.instruction(&Instruction::LocalGet(13));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(17));
        f.instruction(&Instruction::LocalGet(14));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(19));
        f.instruction(&Instruction::LocalGet(18));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.wasi_http_fields_append.unwrap()));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(16));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(14));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Construct outgoing-request (consumes hdrs)
        f.instruction(&Instruction::LocalGet(13));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_new.unwrap(),
        ));
        f.instruction(&Instruction::LocalSet(20));

        // Map method_str (uppercase) -> method discriminant 0..8 or 9=other
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1)); // ToUpper
        f.instruction(&Instruction::Call(self.fn_str_transform));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::I32Const(9));
        f.instruction(&Instruction::LocalSet(21));
        for (disc, &mstr) in self.str_http_methods.iter().enumerate() {
            f.instruction(&Instruction::LocalGet(0));
            f.instruction(&Instruction::I32Const(mstr as i32));
            f.instruction(&Instruction::Call(self.fn_str_eq));
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(disc as i32));
            f.instruction(&Instruction::LocalSet(21));
            f.instruction(&Instruction::End);
        }
        // Empty method defaults to GET (0)
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(21));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::LocalGet(21));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_set_method.unwrap(),
        ));
        f.instruction(&Instruction::Drop);

        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_set_scheme.unwrap(),
        ));
        f.instruction(&Instruction::Drop);

        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_set_authority.unwrap(),
        ));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_outgoing_req.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::LocalGet(12));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_set_path.unwrap(),
        ));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_outgoing_req.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Write optional request body
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_req_body.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(22));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_body_write.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(23));
        emit_write_stream_keep_open(
            &mut f,
            self.wasi_write_flush.unwrap(),
            self.wasi_drop_io_error,
            23,
            3,
            4,
            24,
            25,
            26,
        );
        f.instruction(&Instruction::LocalGet(23));
        f.instruction(&Instruction::Call(self.wasi_drop_stream.unwrap()));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(22));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_body_finish.unwrap(),
        ));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // Call wasi:http/outgoing-handler@0.2.0#handle(req, has_opts=0, opts=0, scratch)
        f.instruction(&Instruction::LocalGet(20));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_handle.unwrap(),
        ));

        // Check result tag at scratch+0 (0 = Ok(future at +8), 1 = Err(error-code))
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(27)); // future

        // Subscribe, block, drop pollable
        f.instruction(&Instruction::LocalGet(27));
        f.instruction(&Instruction::Call(self.wasi_http_future_subscribe.unwrap()));
        f.instruction(&Instruction::LocalTee(28));
        f.instruction(&Instruction::Call(self.wasi_poll_block.unwrap()));
        f.instruction(&Instruction::LocalGet(28));
        f.instruction(&Instruction::Call(self.wasi_drop_pollable.unwrap()));

        // future.get(future, scratch) -> option<result<result<incoming-response, error-code>>>
        // Layout (all align 8): [0]=opt(1=Some), [8]=r_outer(0=Ok), [16]=r_inner(0=Ok), [24]=resp
        f.instruction(&Instruction::LocalGet(27));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.wasi_http_future_get.unwrap()));

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(8, 0)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load8U(mem(16, 0)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Load(mem(24, 2)));
        f.instruction(&Instruction::LocalSet(29));
        f.instruction(&Instruction::LocalGet(27));
        f.instruction(&Instruction::Call(self.wasi_http_drop_future.unwrap()));

        f.instruction(&Instruction::LocalGet(29));
        f.instruction(&Instruction::GlobalSet(resp_g));
        f.instruction(&Instruction::LocalGet(29));
        f.instruction(&Instruction::Call(
            self.wasi_http_incoming_resp_status.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(30));
        f.instruction(&Instruction::GlobalSet(status_g));
        f.instruction(&Instruction::LocalGet(30));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        // Failed async request (e.g. NetPolicy::Deny, DNS error, connection refused)
        f.instruction(&Instruction::LocalGet(27));
        f.instruction(&Instruction::Call(self.wasi_http_drop_future.unwrap()));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_fetch_header(name_str: i32) -> i32`
    pub(super) fn build_fn_http_fetch_header(&self) -> Function {
        // params: 0=name_str; locals: 1=resp, 2=hdrs, 3=res
        let mut f = Function::new([(3, ValType::I32)]);
        f.instruction(&Instruction::GlobalGet(
            self.http_client_resp_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_incoming_resp_headers.unwrap(),
        ));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::Call(self.fn_http_fields_get.unwrap()));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_http_drop_fields.unwrap()));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_fetch_read(max_bytes: i32) -> i32`
    pub(super) fn build_fn_http_fetch_read(&self) -> Function {
        // params: 0=max_bytes; locals: 1=scratch, 2=stream, 3=body, 4=ptr, 5=len, 6=out
        let mut f = Function::new([(6, ValType::I32)]);
        let resp_g = self.http_client_resp_global.unwrap();
        let body_g = self.http_client_body_global.unwrap();
        let stream_g = self.http_client_stream_global.unwrap();
        let eof_g = self.http_client_eof_global.unwrap();

        f.instruction(&Instruction::GlobalGet(eof_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LeS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(16384));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(1_048_576));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1_048_576));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(1));

        f.instruction(&Instruction::GlobalGet(stream_g));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(resp_g));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(resp_g));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_incoming_resp_consume.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(3));
        f.instruction(&Instruction::GlobalSet(body_g));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(
            self.wasi_http_incoming_body_stream.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(body_g));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::GlobalSet(stream_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I64ExtendI32U);
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.wasi_in_blocking_read.unwrap()));

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        if let Some(drop_err) = self.wasi_drop_io_error {
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I32Load8U(mem(4, 0)));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::LocalGet(1));
            f.instruction(&Instruction::I32Load(mem(8, 2)));
            f.instruction(&Instruction::Call(drop_err));
            f.instruction(&Instruction::End);
        }
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_drop_in_stream.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(stream_g));
        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(body_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(body_g));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(eof_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(5));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 4, 5, 6);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_fetch_read_all() -> i32`
    pub(super) fn build_fn_http_fetch_read_all(&self) -> Function {
        // locals: 0=acc, 1=chunk
        let mut f = Function::new([(2, ValType::I32)]);
        let cache_g = self.http_client_body_cache_global.unwrap();

        f.instruction(&Instruction::GlobalGet(cache_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(cache_g));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::I32Const(16384));
        f.instruction(&Instruction::Call(self.fn_http_fetch_read.unwrap()));
        f.instruction(&Instruction::LocalTee(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::Call(self.fn_str_concat));
        f.instruction(&Instruction::LocalSet(0));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::GlobalSet(cache_g));
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__http_fetch_all(method_str, url_str, headers_str, body_str) -> i32`
    pub(super) fn build_fn_http_fetch_all(&self) -> Function {
        let mut f = Function::new([]);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_http_fetch_open.unwrap()));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Call(self.fn_http_fetch_read_all.unwrap()));
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // Outbound WebSocket Client Helpers (`solid:net/websocket@0.1.0`)
    // =========================================================================

    /// `$__ws_connect(url_str: i32, headers_str: i32) -> i32`
    pub(super) fn build_fn_ws_connect(&self) -> Function {
        // params: 0=url_str, 1=headers_str
        // locals: 2=hlen, 3=hpos, 4=line_end, 5=colon_pos, 6=vstart, 7=vend,
        //         8=pairs_buf, 9=pairs_cnt, 10=b, 11=slot_ptr
        let mut f = Function::new([(10, ValType::I32)]);

        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalTee(2));
        f.instruction(&Instruction::If(BlockType::Empty));
        // Support up to 32 headers (32 * 16 = 512 bytes)
        f.instruction(&Instruction::I32Const(512));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(8));

        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::BrIf(1));

        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::I32Const(-1));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(10));
        f.instruction(&Instruction::I32Const(b'\n' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(b':' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32LtS);
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32GtS);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::LocalSet(7));
        // trim trailing \r / space
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32LeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(10));
        f.instruction(&Instruction::I32Const(b'\r' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        // trim leading space / tab
        f.instruction(&Instruction::Block(BlockType::Empty));
        f.instruction(&Instruction::Loop(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::I32GeU);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(10));
        f.instruction(&Instruction::I32Const(b' ' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(b'\t' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::BrIf(1));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // slot = pairs_buf + pairs_cnt * 16
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(16));
        f.instruction(&Instruction::I32Mul);
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalTee(11));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store(mem(0, 2)));

        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Store(mem(4, 2)));

        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::I32Store(mem(8, 2)));

        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::LocalGet(7));
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Sub);
        f.instruction(&Instruction::I32Store(mem(12, 2)));

        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(9));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::Br(0));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Const(4));
        f.instruction(&Instruction::I32Add);
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::LocalGet(8));
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::Call(self.solid_ws_connect.unwrap()));
        f.instruction(&Instruction::End);
        f
    }

    /// `$__ws_recv(handle: i32, timeout_ms: i32) -> i32`
    pub(super) fn build_fn_ws_recv(&self) -> Function {
        // params: 0=handle, 1=timeout_ms
        // locals: 2=scratch, 3=ptr, 4=len, 5=out
        let mut f = Function::new([(4, ValType::I32)]);
        let ok_g = self.ws_last_ok_global.unwrap();

        f.instruction(&Instruction::I32Const(32));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.solid_ws_recv.unwrap()));

        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(ok_g));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(4));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 3, 4, 5);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::Return);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(ok_g));
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::End);
        f
    }

    // =========================================================================
    // Upgraded `wasi:http/incoming-handler@0.2.0#handle` Entrypoint
    // (Full Streaming Req/Res + Headers + Query + Auto Inbound WebSocket Routing)
    // =========================================================================

    pub(super) fn compile_http_handle_v2(&self, spec: HttpHandlerSpec) -> Function {
        // params: 0=req, 1=resp_out
        // locals:
        //  2=scratch, 3=body_str, 4=ct_str, 5=method_str, 6=path_str,
        //  7=tmp_ptr, 8=tmp_len, 9=dst_str, 10=disc, 11=ws_handled,
        //  12=ws_conn_id, 13=ws_msg, 14=ws_opcode
        let mut f = Function::new([(13, ValType::I32)]);

        // 1. One-time module initialization
        let init_done = self.http_init_done_global.unwrap();
        let fn_init = self.fn_http_init.unwrap();
        f.instruction(&Instruction::GlobalGet(init_done));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::GlobalSet(init_done));
        f.instruction(&Instruction::Call(fn_init));
        f.instruction(&Instruction::End);

        // 2. Initialize per-request globals cleanly
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::GlobalSet(self.http_req_handle_global.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_req_body_handle_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_req_stream_handle_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_req_body_eof_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_req_body_cache_global.unwrap(),
        ));
        f.instruction(&Instruction::LocalGet(1));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_outparam_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(200));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_status_global.unwrap(),
        ));
        f.instruction(&Instruction::Call(self.wasi_http_fields_new.unwrap()));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_headers_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(self.http_resp_sent_global.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(self.http_resp_body_global.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_stream_global.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(
            self.http_resp_form_started_global.unwrap(),
        ));

        // 3. Allocate 64-byte scratch buffer
        f.instruction(&Instruction::I32Const(64));
        f.instruction(&Instruction::Call(self.fn_alloc));
        f.instruction(&Instruction::LocalSet(2));

        // 4. Always extract & cache path-with-query
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_http_req_path.unwrap()));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(8));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 7, 8, 9);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::Else);
        f.instruction(&Instruction::I32Const(self.str_slash as i32));
        f.instruction(&Instruction::LocalSet(6));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::GlobalSet(
            self.http_req_path_query_global.unwrap(),
        ));

        // 5. Always extract & cache HTTP method
        f.instruction(&Instruction::LocalGet(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(self.wasi_http_req_method.unwrap()));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load8U(mem(0, 0)));
        f.instruction(&Instruction::LocalSet(10));
        f.instruction(&Instruction::I32Const(self.str_http_methods[0] as i32));
        f.instruction(&Instruction::LocalSet(5));
        for (disc, &sptr) in self.str_http_methods.iter().enumerate().skip(1) {
            f.instruction(&Instruction::LocalGet(10));
            f.instruction(&Instruction::I32Const(disc as i32));
            f.instruction(&Instruction::I32Eq);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(sptr as i32));
            f.instruction(&Instruction::LocalSet(5));
            f.instruction(&Instruction::End);
        }
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(9));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(4, 2)));
        f.instruction(&Instruction::LocalSet(7));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::I32Load(mem(8, 2)));
        f.instruction(&Instruction::LocalSet(8));
        emit_box_raw_bytes(&mut f, self.fn_alloc, 7, 8, 9);
        f.instruction(&Instruction::LocalGet(9));
        f.instruction(&Instruction::LocalSet(5));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(5));
        f.instruction(&Instruction::GlobalSet(self.http_req_method_global.unwrap()));

        // Default body_str = ""
        f.instruction(&Instruction::I32Const(self.str_empty as i32));
        f.instruction(&Instruction::LocalSet(3));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalSet(11)); // ws_handled = 0

        // Helper: reads a WS metadata string from header first, falling back to query param
        // (supports both `x-solid-ws-*` header hosts and query-only WS gateway hosts).
        let emit_ws_meta_str = |f: &mut Function, hdr_str: u32, qp_str: u32, dst_local: u32| {
            f.instruction(&Instruction::I32Const(hdr_str as i32));
            f.instruction(&Instruction::Call(self.fn_http_req_header.unwrap()));
            f.instruction(&Instruction::LocalSet(dst_local));
            f.instruction(&Instruction::LocalGet(dst_local));
            f.instruction(&Instruction::I32Load(mem(0, 2)));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(qp_str as i32));
            f.instruction(&Instruction::Call(self.fn_http_req_query_get.unwrap()));
            f.instruction(&Instruction::LocalSet(dst_local));
            f.instruction(&Instruction::End);
        };

        // 6. Auto-route inbound WebSocket gateway events (/_solid/ws/{connect,message,disconnect})
        let emit_ws_dispatch = |f: &mut Function,
                                ws: WsHandlerSpec,
                                prefix_str: u32,
                                is_message: bool| {
            f.instruction(&Instruction::LocalGet(11));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::LocalGet(6));
            f.instruction(&Instruction::I32Const(prefix_str as i32));
            f.instruction(&Instruction::I32Const(0));
            f.instruction(&Instruction::Call(self.fn_str_starts_ends));
            f.instruction(&Instruction::I32And);
            f.instruction(&Instruction::If(BlockType::Empty));
            f.instruction(&Instruction::I32Const(1));
            f.instruction(&Instruction::LocalSet(11));

            let target = self.user_fn_base + ws.func_id as u32;
            if ws.is_req_res {
                f.instruction(&Instruction::I32Const(1));
                f.instruction(&Instruction::I32Const(1));
                f.instruction(&Instruction::Call(target));
                if ws.returns_string {
                    f.instruction(&Instruction::LocalSet(3));
                }
            } else {
                if ws.param_count >= 1 {
                    if is_message && ws.param_count == 1 {
                        // onWsMessage(msg)
                        f.instruction(&Instruction::Call(self.fn_http_req_body_all.unwrap()));
                        f.instruction(&Instruction::LocalSet(13));
                        f.instruction(&Instruction::LocalGet(13));
                    } else {
                        // First arg is conn_id (header `x-solid-ws-connection-id` or query `connection_id`)
                        emit_ws_meta_str(f, self.str_hdr_ws_conn_id, self.str_qp_ws_conn_id, 12);
                        f.instruction(&Instruction::LocalGet(12));
                        if ws.param_count >= 2 {
                            if is_message {
                                f.instruction(&Instruction::Call(
                                    self.fn_http_req_body_all.unwrap(),
                                ));
                                f.instruction(&Instruction::LocalSet(13));
                                f.instruction(&Instruction::LocalGet(13));
                            } else {
                                emit_ws_meta_str(f, self.str_hdr_ws_path, self.str_qp_ws_path, 13);
                                f.instruction(&Instruction::LocalGet(13));
                            }
                        }
                        if ws.param_count >= 3 {
                            emit_ws_meta_str(f, self.str_hdr_ws_opcode, self.str_qp_ws_opcode, 14);
                            f.instruction(&Instruction::LocalGet(14));
                        }
                    }
                }
                if ws.returns_string {
                    f.instruction(&Instruction::Call(target));
                    f.instruction(&Instruction::LocalSet(3));
                } else {
                    let cap_active = self.http_capture_active_global.unwrap();
                    let cap_str = self.http_capture_str_global.unwrap();
                    let sent_g = self.http_resp_sent_global.unwrap();
                    f.instruction(&Instruction::I32Const(self.str_empty as i32));
                    f.instruction(&Instruction::GlobalSet(cap_str));
                    f.instruction(&Instruction::I32Const(1));
                    f.instruction(&Instruction::GlobalSet(cap_active));
                    f.instruction(&Instruction::Call(target));
                    f.instruction(&Instruction::I32Const(0));
                    f.instruction(&Instruction::GlobalSet(cap_active));
                    // Only treat captured stdout as WS reply when the handler did not already
                    // stream a response via `wsSendTo` / `wsBroadcast` / `res.write`.
                    f.instruction(&Instruction::GlobalGet(sent_g));
                    f.instruction(&Instruction::I32Eqz);
                    f.instruction(&Instruction::If(BlockType::Empty));
                    f.instruction(&Instruction::GlobalGet(cap_str));
                    f.instruction(&Instruction::LocalSet(3));
                    f.instruction(&Instruction::End);
                }
            }
            f.instruction(&Instruction::End);
        };

        if let Some(ws_c) = spec.ws_connect {
            emit_ws_dispatch(&mut f, ws_c, self.str_ws_connect_path, false);
        }
        if let Some(ws_m) = spec.ws_message {
            emit_ws_dispatch(&mut f, ws_m, self.str_ws_message_path, true);
        }
        if let Some(ws_d) = spec.ws_disconnect {
            emit_ws_dispatch(&mut f, ws_d, self.str_ws_disconnect_path, false);
        }

        // Unhandled `/_solid/ws/*` lifecycle events (e.g. connect/disconnect when only on_ws_message
        // is defined) must return an empty 200 OK and NEVER fall through to the normal HTTP handler.
        f.instruction(&Instruction::LocalGet(11));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::LocalGet(6));
        f.instruction(&Instruction::I32Const(self.str_ws_prefix as i32));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::Call(self.fn_str_starts_ends));
        f.instruction(&Instruction::I32And);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(1));
        f.instruction(&Instruction::LocalSet(11));
        f.instruction(&Instruction::End);

        // 7. Call HTTP handler if not already handled by a WS lifecycle hook
        if let Some(func_id) = spec.func_id {
            f.instruction(&Instruction::LocalGet(11));
            f.instruction(&Instruction::I32Eqz);
            f.instruction(&Instruction::If(BlockType::Empty));

            let target_fn = self.user_fn_base + func_id as u32;
            let use_stdout_capture = !spec.returns_string
                && !spec.returns_response
                && matches!(spec.param_mode, HttpParamMode::None);
            if use_stdout_capture {
                let cap_active = self.http_capture_active_global.unwrap();
                let cap_str = self.http_capture_str_global.unwrap();
                f.instruction(&Instruction::I32Const(self.str_empty as i32));
                f.instruction(&Instruction::GlobalSet(cap_str));
                f.instruction(&Instruction::I32Const(1));
                f.instruction(&Instruction::GlobalSet(cap_active));
            }
            match spec.param_mode {
                HttpParamMode::None => {}
                HttpParamMode::Path => {
                    f.instruction(&Instruction::LocalGet(6));
                }
                HttpParamMode::MethodPath => {
                    f.instruction(&Instruction::LocalGet(5));
                    f.instruction(&Instruction::LocalGet(6));
                }
                HttpParamMode::RequestObj => {
                    f.instruction(&Instruction::I32Const(1));
                }
                HttpParamMode::RequestResponseObj => {
                    f.instruction(&Instruction::I32Const(1));
                    f.instruction(&Instruction::I32Const(1));
                }
            }
            f.instruction(&Instruction::Call(target_fn));
            if spec.returns_string {
                f.instruction(&Instruction::LocalSet(3));
            } else if spec.returns_response {
                // `new Response(...)` / `Response.json(...)` already wrote headers/body; drop handle.
                f.instruction(&Instruction::Drop);
            } else if use_stdout_capture {
                let cap_active = self.http_capture_active_global.unwrap();
                let cap_str = self.http_capture_str_global.unwrap();
                f.instruction(&Instruction::I32Const(0));
                f.instruction(&Instruction::GlobalSet(cap_active));
                f.instruction(&Instruction::GlobalGet(cap_str));
                f.instruction(&Instruction::LocalSet(3));
            }
            f.instruction(&Instruction::End);
        }

        // 8. Clean up any open outbound HTTP client resources cleanly
        if let Some(close_fetch) = self.fn_http_fetch_close {
            f.instruction(&Instruction::Call(close_fetch));
        }

        // 9. Drop incoming request resources in strict child-before-parent order
        let in_stream_g = self.http_req_stream_handle_global.unwrap();
        let in_body_g = self.http_req_body_handle_global.unwrap();
        let in_req_g = self.http_req_handle_global.unwrap();

        f.instruction(&Instruction::GlobalGet(in_stream_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(in_stream_g));
        f.instruction(&Instruction::Call(self.wasi_drop_in_stream.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(in_stream_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(in_body_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(in_body_g));
        f.instruction(&Instruction::Call(
            self.wasi_http_drop_incoming_body.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(in_body_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(in_req_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(in_req_g));
        f.instruction(&Instruction::Call(self.wasi_http_drop_incoming_req.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(in_req_g));
        f.instruction(&Instruction::End);

        // 10. Finalize HTTP response (supports BOTH buffered return AND streaming http_write!)
        let sent_g = self.http_resp_sent_global.unwrap();
        f.instruction(&Instruction::GlobalGet(sent_g));
        f.instruction(&Instruction::I32Eqz);
        f.instruction(&Instruction::If(BlockType::Empty));
        // Auto-detect Content-Type from returned body if user didn't set Content-Type
        f.instruction(&Instruction::I32Const(self.str_ct_text as i32));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32GtU);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Load8U(mem(4, 0)));
        f.instruction(&Instruction::LocalTee(10));
        f.instruction(&Instruction::I32Const(b'{' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(b'[' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::I32Or);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_ct_json as i32));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::LocalGet(10));
        f.instruction(&Instruction::I32Const(b'<' as i32));
        f.instruction(&Instruction::I32Eq);
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::I32Const(self.str_ct_html as i32));
        f.instruction(&Instruction::LocalSet(4));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::LocalGet(4));
        f.instruction(&Instruction::Call(self.fn_http_resp_flush.unwrap()));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_http_resp_write.unwrap()));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::Else);
        // Already streamed via http_write: append returned body_str only if non-empty
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::I32Load(mem(0, 2)));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::LocalGet(3));
        f.instruction(&Instruction::Call(self.fn_http_resp_write.unwrap()));
        f.instruction(&Instruction::End);
        f.instruction(&Instruction::End);

        // 11. Drop output-stream and finish outgoing-body in strict child-before-parent order
        let out_stream_g = self.http_resp_stream_global.unwrap();
        let out_body_g = self.http_resp_body_global.unwrap();
        f.instruction(&Instruction::GlobalGet(out_stream_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(out_stream_g));
        f.instruction(&Instruction::Call(self.wasi_drop_stream.unwrap()));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(out_stream_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::GlobalGet(out_body_g));
        f.instruction(&Instruction::If(BlockType::Empty));
        f.instruction(&Instruction::GlobalGet(out_body_g));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::LocalGet(2));
        f.instruction(&Instruction::Call(
            self.wasi_http_outgoing_body_finish.unwrap(),
        ));
        f.instruction(&Instruction::I32Const(0));
        f.instruction(&Instruction::GlobalSet(out_body_g));
        f.instruction(&Instruction::End);

        f.instruction(&Instruction::End);
        f
    }
}
