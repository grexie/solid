//! Pure-Rust native machine-code emitters for OS entry trampolines (`_start`) and
//! bare-metal OS syscall intrinsics (`__solid_os_write`, `__solid_os_exit`) across:
//! - ARM64 (`aarch64`): Linux (`svc #0`), macOS (`svc #0x80`), Windows ARM64 (PE IAT)
//! - x86-64 (`x86_64`): Linux (`syscall`), macOS (`syscall`), Windows x64 (PE IAT)
//!
//! 100% Position-Independent Code (PIE) using PC-relative addressing (`adrp + add` on ARM64,
//! `lea reg, [rip + disp32]` on x86-64) so binaries work cleanly under ASLR on macOS, Linux,
//! and Windows with ZERO libc, ZERO external linker, and ZERO LLVM.

use crate::pipeline::{NativeArch, NativeOs};

/// Byte offsets of fields inside `VmCtx` (stored at the start of `.data`).
pub const VMCTX_MEM_BASE_OFF: u32 = 0;
pub const VMCTX_MEM_PAGES_OFF: u32 = 8;
pub const VMCTX_MEM_MAX_PAGES_OFF: u32 = 16;
pub const VMCTX_GLOBALS_PTR_OFF: u32 = 24;
pub const VMCTX_TABLE_PTR_OFF: u32 = 32;
pub const VMCTX_TABLE_LEN_OFF: u32 = 40;
pub const VMCTX_SIZE: usize = 48;

/// Description of where each data segment lives in `.rodata` and where to copy it in linear memory.
#[derive(Debug, Clone)]
pub struct RodataCopyDesc {
    pub rodata_offset: u64,
    pub mem_offset: u64,
    pub len: u64,
}

/// Parameters required to emit the final `_start` entry trampoline once layout addresses are known.
#[derive(Debug, Clone)]
pub struct StartTrampolineSpec {
    pub arch: NativeArch,
    pub os: NativeOs,
    pub start_vaddr: u64,
    pub vmctx_vaddr: u64,
    pub globals_vaddr: u64,
    pub table_vaddr: u64,
    pub table_len: u64,
    pub bss_mem_vaddr: u64,
    pub initial_mem_pages: u64,
    pub max_mem_pages: u64,
    pub rodata_vaddr: u64,
    pub copies: Vec<RodataCopyDesc>,
    /// Indirect table entries: `(slot_index, target_fn_vaddr, canonical_sig_id)` (`SOLID-006`)
    pub table_inits: Vec<(u32, u64, u64)>,
    pub entry_fn_vaddr: u64,
    pub entry_returns_i32: bool,
    pub os_exit_vaddr: u64,
}

/// Emits `__solid_os_write(fd: i64, ptr: i64, len: i64) -> i64` in native machine code.
/// Calling convention matches the target platform ABI (AAPCS64 / SysV AMD64 / Win64).
/// Enforces strict stdout (`1`) / stderr (`2`) fd allowlist before issuing any OS syscall (`SOLID-006`).
pub fn emit_os_write_stub(
    arch: NativeArch,
    os: NativeOs,
    stub_vaddr: u64,
    win_iat_vaddr: u64, // PE32+: [0]=GetStdHandle, [8]=WriteFile, [16]=ExitProcess
) -> Vec<u8> {
    match (arch, os) {
        (NativeArch::Aarch64, NativeOs::Linux) => {
            // Allow only fd == 1 (stdout) or fd == 2 (stderr); otherwise return -1 without syscall.
            emit_arm64_words(&[
                0xF100_041F, // cmp x0, #1
                0x5400_00A0, // b.eq +20 (index 6)
                0xF100_081F, // cmp x0, #2
                0x5400_0060, // b.eq +12 (index 6)
                0x9280_0000, // movn x0, #0 (-1)
                0xD65F_03C0, // ret
                arm64_movz(8, 64, 0), // SYS_write
                0xD400_0001,          // svc #0
                0xD65F_03C0,          // ret
            ])
        }
        (NativeArch::Aarch64, NativeOs::Darwin) => {
            emit_arm64_words(&[
                0xF100_041F, // cmp x0, #1
                0x5400_00A0, // b.eq +20 (index 6)
                0xF100_081F, // cmp x0, #2
                0x5400_0060, // b.eq +12 (index 6)
                0x9280_0000, // movn x0, #0 (-1)
                0xD65F_03C0, // ret
                arm64_movz(16, 4, 0), // SYS_write
                0xD400_1001,          // svc #0x80
                0xD65F_03C0,          // ret
            ])
        }
        (NativeArch::X86_64, NativeOs::Linux) => {
            let mut b = Vec::new();
            // Allow only rdi == 1 or rdi == 2; else return -1 without syscall.
            b.extend_from_slice(&[0x48, 0x83, 0xFF, 0x01]); // cmp rdi, 1
            b.extend_from_slice(&[0x74, 0x0E]); // je +14
            b.extend_from_slice(&[0x48, 0x83, 0xFF, 0x02]); // cmp rdi, 2
            b.extend_from_slice(&[0x74, 0x08]); // je +8
            b.extend_from_slice(&[0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]); // mov rax, -1
            b.push(0xC3); // ret
            b.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1
            b.extend_from_slice(&[0x0F, 0x05]); // syscall
            b.push(0xC3); // ret
            b
        }
        (NativeArch::X86_64, NativeOs::Darwin) => {
            let mut b = Vec::new();
            b.extend_from_slice(&[0x48, 0x83, 0xFF, 0x01]); // cmp rdi, 1
            b.extend_from_slice(&[0x74, 0x0E]); // je +14
            b.extend_from_slice(&[0x48, 0x83, 0xFF, 0x02]); // cmp rdi, 2
            b.extend_from_slice(&[0x74, 0x08]); // je +8
            b.extend_from_slice(&[0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]); // mov rax, -1
            b.push(0xC3); // ret
            b.extend_from_slice(&[0xB8, 0x04, 0x00, 0x00, 0x02]); // mov eax, 0x02000004
            b.extend_from_slice(&[0x0F, 0x05]); // syscall
            b.push(0xC3); // ret
            b
        }
        (NativeArch::X86_64, NativeOs::Windows) => {
            let mut b = Vec::new();
            // Allow only rcx == 1 or rcx == 2; else return -1.
            b.extend_from_slice(&[0x48, 0x83, 0xF9, 0x01]); // cmp rcx, 1
            b.extend_from_slice(&[0x74, 0x0E]); // je +14
            b.extend_from_slice(&[0x48, 0x83, 0xF9, 0x02]); // cmp rcx, 2
            b.extend_from_slice(&[0x74, 0x08]); // je +8
            b.extend_from_slice(&[0x48, 0xC7, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF]); // mov rax, -1
            b.push(0xC3); // ret
            b.extend_from_slice(&[0x53, 0x56, 0x57]); // push rbx; push rsi; push rdi
            b.extend_from_slice(&[0x48, 0x83, 0xEC, 0x38]); // sub rsp, 56
            b.extend_from_slice(&[0x48, 0x89, 0xD3]); // mov rbx, rdx
            b.extend_from_slice(&[0x4C, 0x89, 0xC6]); // mov rsi, r8
            b.extend_from_slice(&[0x83, 0xF9, 0x02]); // cmp ecx, 2
            b.extend_from_slice(&[0x75, 0x07]); // jne +7
            b.extend_from_slice(&[0xB9, 0xF4, 0xFF, 0xFF, 0xFF]); // mov ecx, -12 (STD_ERROR_HANDLE)
            b.extend_from_slice(&[0xEB, 0x05]); // jmp +5
            b.extend_from_slice(&[0xB9, 0xF5, 0xFF, 0xFF, 0xFF]); // mov ecx, -11 (STD_OUTPUT_HANDLE)
            let next_rip1 = stub_vaddr + b.len() as u64 + 6;
            let disp1 = (win_iat_vaddr as i64 - next_rip1 as i64) as i32;
            b.extend_from_slice(&[0xFF, 0x15]);
            b.extend_from_slice(&disp1.to_le_bytes());
            b.extend_from_slice(&[0x48, 0x89, 0xC1]); // mov rcx, rax
            b.extend_from_slice(&[0x48, 0x89, 0xDA]); // mov rdx, rbx
            b.extend_from_slice(&[0x41, 0x89, 0xF0]); // mov r8d, esi
            b.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x28]); // lea r9, [rsp+40]
            b.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]); // mov qword [rsp+32], 0
            let next_rip2 = stub_vaddr + b.len() as u64 + 6;
            let disp2 = ((win_iat_vaddr + 8) as i64 - next_rip2 as i64) as i32;
            b.extend_from_slice(&[0xFF, 0x15]);
            b.extend_from_slice(&disp2.to_le_bytes());
            b.extend_from_slice(&[0x8B, 0x44, 0x24, 0x28]); // mov eax, [rsp+40]
            b.extend_from_slice(&[0x48, 0x83, 0xC4, 0x38]); // add rsp, 56
            b.extend_from_slice(&[0x5F, 0x5E, 0x5B, 0xC3]); // pop rdi; pop rsi; pop rbx; ret
            b
        }
        (NativeArch::Aarch64, NativeOs::Windows) => {
            let mut w = Vec::new();
            // Allow only x0 == 1 or x0 == 2; else return -1.
            w.push(0xF100_041F); // cmp x0, #1
            w.push(0x5400_00A0); // b.eq +20
            w.push(0xF100_081F); // cmp x0, #2
            w.push(0x5400_0060); // b.eq +12
            w.push(0x9280_0000); // movn x0, #0 (-1)
            w.push(0xD65F_03C0); // ret
            w.push(0xA9BD_7BFD); // stp x29, x30, [sp, #-48]!
            w.push(0xA901_53F3); // stp x19, x20, [sp, #16]
            w.push(0xAA01_03F3); // mov x19, x1 (buf)
            w.push(0xAA02_03F4); // mov x20, x2 (len)
            w.push(0xF100_081F); // cmp x0, #2
            w.push(0x9280_0140); // movn x0, #10 (-11)
            w.push(0x5400_0041); // b.ne +8 (skip next)
            w.push(0x9280_0160); // movn x0, #11 (-12)
            let pc1 = stub_vaddr + (w.len() * 4) as u64;
            emit_arm64_adrp_ldr(&mut w, 16, pc1, win_iat_vaddr);
            w.push(0xD63F_0200); // blr x16
            w.push(0xAA13_03E1); // mov x1, x19
            w.push(0xAA14_03E2); // mov x2, x20
            w.push(0x9100_83E3); // add x3, sp, #32
            w.push(0xD280_0004); // mov x4, #0
            let pc2 = stub_vaddr + (w.len() * 4) as u64;
            emit_arm64_adrp_ldr(&mut w, 16, pc2, win_iat_vaddr + 8);
            w.push(0xD63F_0200); // blr x16
            w.push(0xB940_23E0); // ldr w0, [sp, #32]
            w.push(0xA941_53F3); // ldp x19, x20, [sp, #16]
            w.push(0xA8C3_7BFD); // ldp x29, x30, [sp], #48
            w.push(0xD65F_03C0); // ret
            emit_arm64_words(&w)
        }
    }
}

/// Emits `__solid_os_exit(code: i64) -> !` in native machine code.
pub fn emit_os_exit_stub(
    arch: NativeArch,
    os: NativeOs,
    stub_vaddr: u64,
    win_iat_vaddr: u64,
) -> Vec<u8> {
    match (arch, os) {
        (NativeArch::Aarch64, NativeOs::Linux) => emit_arm64_words(&[
            arm64_movz(8, 94, 0), // SYS_exit_group = 94
            0xD400_0001,          // svc #0
            0xD420_0000,          // brk #0
        ]),
        (NativeArch::Aarch64, NativeOs::Darwin) => emit_arm64_words(&[
            arm64_movz(16, 1, 0), // SYS_exit = 1
            0xD400_1001,          // svc #0x80
            0xD420_0000,          // brk #0
        ]),
        (NativeArch::X86_64, NativeOs::Linux) => {
            let mut b = Vec::new();
            b.extend_from_slice(&[0xB8, 0xE7, 0x00, 0x00, 0x00]); // mov eax, 231 (SYS_exit_group)
            b.extend_from_slice(&[0x0F, 0x05]); // syscall
            b.extend_from_slice(&[0x0F, 0x0B]); // ud2
            b
        }
        (NativeArch::X86_64, NativeOs::Darwin) => {
            let mut b = Vec::new();
            b.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x02]); // mov eax, 0x02000001 (SYS_exit)
            b.extend_from_slice(&[0x0F, 0x05]); // syscall
            b.extend_from_slice(&[0x0F, 0x0B]); // ud2
            b
        }
        (NativeArch::X86_64, NativeOs::Windows) => {
            // Win64: rcx already holds exit code -> sub rsp, 40 ; call [rip + ExitProcess_iat]
            let mut b = Vec::new();
            b.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 40
            let next_rip = stub_vaddr + b.len() as u64 + 6;
            let disp = ((win_iat_vaddr + 16) as i64 - next_rip as i64) as i32;
            b.extend_from_slice(&[0xFF, 0x15]);
            b.extend_from_slice(&disp.to_le_bytes());
            b.extend_from_slice(&[0x0F, 0x0B]); // ud2
            b
        }
        (NativeArch::Aarch64, NativeOs::Windows) => {
            let mut w = Vec::new();
            let pc = stub_vaddr;
            emit_arm64_adrp_ldr(&mut w, 16, pc, win_iat_vaddr + 16);
            w.push(0xD63F_0200); // blr x16
            w.push(0xD420_0000); // brk #0
            emit_arm64_words(&w)
        }
    }
}

/// Emits the native `_start` entry trampoline that initializes `VmCtx`, copies all active Wasm
/// data segments into linear memory, populates the indirect call table, calls the compiled Wasm
/// entry function, and exits cleanly via `__solid_os_exit`.
pub fn emit_start_trampoline(spec: &StartTrampolineSpec) -> Vec<u8> {
    match spec.arch {
        NativeArch::Aarch64 => emit_start_arm64(spec),
        NativeArch::X86_64 => emit_start_x86_64(spec),
    }
}

fn emit_start_arm64(spec: &StartTrampolineSpec) -> Vec<u8> {
    let mut w = Vec::<u32>::new();
    let cur_pc = |w: &Vec<u32>| spec.start_vaddr + (w.len() * 4) as u64;

    // Align stack frame (16-byte aligned)
    w.push(0xA9BF_7BFD); // stp x29, x30, [sp, #-16]!
    w.push(0x9100_03FD); // mov x29, sp

    // x19 = &vmctx (PC-relative adrp + add)
    let pc = cur_pc(&w);
    emit_arm64_adrp_add(&mut w, 19, pc, spec.vmctx_vaddr);
    // x20 = bss_mem_vaddr (linear memory base)
    let pc = cur_pc(&w);
    emit_arm64_adrp_add(&mut w, 20, pc, spec.bss_mem_vaddr);
    // x21 = globals_vaddr
    let pc = cur_pc(&w);
    emit_arm64_adrp_add(&mut w, 21, pc, spec.globals_vaddr);
    // x22 = table_vaddr
    let pc = cur_pc(&w);
    emit_arm64_adrp_add(&mut w, 22, pc, spec.table_vaddr);

    // Populate VmCtx fields:
    w.push(arm64_str_uimm(20, 19, VMCTX_MEM_BASE_OFF / 8));
    emit_arm64_mov_u64(&mut w, 9, spec.initial_mem_pages);
    w.push(arm64_str_uimm(9, 19, VMCTX_MEM_PAGES_OFF / 8));
    emit_arm64_mov_u64(&mut w, 9, spec.max_mem_pages);
    w.push(arm64_str_uimm(9, 19, VMCTX_MEM_MAX_PAGES_OFF / 8));
    w.push(arm64_str_uimm(21, 19, VMCTX_GLOBALS_PTR_OFF / 8));
    w.push(arm64_str_uimm(22, 19, VMCTX_TABLE_PTR_OFF / 8));
    emit_arm64_mov_u64(&mut w, 9, spec.table_len);
    w.push(arm64_str_uimm(9, 19, VMCTX_TABLE_LEN_OFF / 8));

    // Copy active data segments from .rodata to linear memory (byte loop)
    for copy in &spec.copies {
        if copy.len == 0 {
            continue;
        }
        // x9 = src (rodata_vaddr + copy.rodata_offset)
        let pc = cur_pc(&w);
        emit_arm64_adrp_add(&mut w, 9, pc, spec.rodata_vaddr + copy.rodata_offset);
        // x10 = dst (x20 + copy.mem_offset)
        emit_arm64_mov_u64(&mut w, 10, copy.mem_offset);
        w.push(0x8B14_014A); // add x10, x10, x20
        // x11 = len
        emit_arm64_mov_u64(&mut w, 11, copy.len);
        // loop: ldrb w12, [x9], #1 ; strb w12, [x10], #1 ; subs x11, x11, #1 ; b.ne loop (-12 bytes = -3 insns)
        w.push(0x3840_152C); // ldrb w12, [x9], #1
        w.push(0x3800_154C); // strb w12, [x10], #1
        w.push(0xF100_056B); // subs x11, x11, #1
        w.push(0x54FF_FFA1); // b.ne #-12
    }

    // Populate 16-byte indirect call table slots: [slot*16 + 0] = fn_ptr, [slot*16 + 8] = sig_id (`SOLID-006`)
    for &(slot, fn_vaddr, sig_id) in &spec.table_inits {
        let pc = cur_pc(&w);
        emit_arm64_adrp_add(&mut w, 9, pc, fn_vaddr);
        emit_arm64_mov_u64(&mut w, 10, (slot as u64) * 16);
        w.push(0xF82A_6AC9); // str x9, [x22, x10]
        emit_arm64_mov_u64(&mut w, 9, sig_id);
        emit_arm64_mov_u64(&mut w, 10, (slot as u64) * 16 + 8);
        w.push(0xF82A_6AC9); // str x9, [x22, x10]
    }

    // Call Wasm entry function: x0 = vmctx (x19)
    w.push(0xAA13_03E0); // mov x0, x19
    let bl_pc = cur_pc(&w);
    w.push(arm64_bl(bl_pc, spec.entry_fn_vaddr));

    // Exit code: if entry_returns_i32, keep w0 (zero-extended), else 0
    if !spec.entry_returns_i32 {
        w.push(arm64_movz(0, 0, 0));
    } else {
        w.push(0x2A00_03E0); // mov w0, w0 (zero-extend 32->64)
    }

    // Call __solid_os_exit(x0)
    let exit_pc = cur_pc(&w);
    w.push(arm64_bl(exit_pc, spec.os_exit_vaddr));

    emit_arm64_words(&w)
}

fn emit_start_x86_64(spec: &StartTrampolineSpec) -> Vec<u8> {
    let mut b = Vec::<u8>::new();
    let cur_rip = |b: &Vec<u8>| spec.start_vaddr + b.len() as u64;

    // Ensure 16-byte stack alignment before calls
    b.extend_from_slice(&[0x48, 0x83, 0xE4, 0xF0]); // and rsp, -16
    if spec.os == NativeOs::Windows {
        b.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]); // sub rsp, 32 (Win64 shadow space)
    }

    // rbx = &vmctx, r12 = bss_mem_vaddr, r13 = globals_vaddr, r14 = table_vaddr
    let rip = cur_rip(&b);
    emit_x64_lea_rip(&mut b, 3, false, rip, spec.vmctx_vaddr); // lea rbx, [rip+...]
    let rip = cur_rip(&b);
    emit_x64_lea_rip(&mut b, 4, true, rip, spec.bss_mem_vaddr); // lea r12, [rip+...]
    let rip = cur_rip(&b);
    emit_x64_lea_rip(&mut b, 5, true, rip, spec.globals_vaddr); // lea r13, [rip+...]
    let rip = cur_rip(&b);
    emit_x64_lea_rip(&mut b, 6, true, rip, spec.table_vaddr); // lea r14, [rip+...]

    // Store VmCtx fields relative to rbx
    // mov [rbx + 0], r12
    b.extend_from_slice(&[0x4C, 0x89, 0x23]);
    // mov rax, initial_mem_pages ; mov [rbx + 8], rax
    emit_x64_mov_rax_u64(&mut b, spec.initial_mem_pages);
    b.extend_from_slice(&[0x48, 0x89, 0x43, VMCTX_MEM_PAGES_OFF as u8]);
    // mov rax, max_mem_pages ; mov [rbx + 16], rax
    emit_x64_mov_rax_u64(&mut b, spec.max_mem_pages);
    b.extend_from_slice(&[0x48, 0x89, 0x43, VMCTX_MEM_MAX_PAGES_OFF as u8]);
    // mov [rbx + 24], r13
    b.extend_from_slice(&[0x4C, 0x89, 0x6B, VMCTX_GLOBALS_PTR_OFF as u8]);
    // mov [rbx + 32], r14
    b.extend_from_slice(&[0x4C, 0x89, 0x73, VMCTX_TABLE_PTR_OFF as u8]);
    // mov rax, table_len ; mov [rbx + 40], rax
    emit_x64_mov_rax_u64(&mut b, spec.table_len);
    b.extend_from_slice(&[0x48, 0x89, 0x43, VMCTX_TABLE_LEN_OFF as u8]);

    // Copy active data segments using `rep movsb` (rsi=src, rdi=dst, rcx=len)
    for copy in &spec.copies {
        if copy.len == 0 {
            continue;
        }
        let rip = cur_rip(&b);
        emit_x64_lea_rip(&mut b, 6, false, rip, spec.rodata_vaddr + copy.rodata_offset); // lea rsi, [rip+...]
        emit_x64_mov_rax_u64(&mut b, copy.mem_offset);
        b.extend_from_slice(&[0x4C, 0x01, 0xE0]); // add rax, r12
        b.extend_from_slice(&[0x48, 0x89, 0xC7]); // mov rdi, rax
        // mov rcx, copy.len
        b.extend_from_slice(&[0x48, 0xB9]);
        b.extend_from_slice(&copy.len.to_le_bytes());
        b.extend_from_slice(&[0xF3, 0xA4]); // rep movsb
    }

    // Populate 16-byte indirect call table slots: [slot*16 + 0] = fn_ptr, [slot*16 + 8] = sig_id (`SOLID-006`)
    for &(slot, fn_vaddr, sig_id) in &spec.table_inits {
        let rip = cur_rip(&b);
        emit_x64_lea_rip(&mut b, 0, false, rip, fn_vaddr); // lea rax, [rip+...]
        b.extend_from_slice(&[0x48, 0xB9]); // mov rcx, slot*16
        b.extend_from_slice(&((slot as u64) * 16).to_le_bytes());
        b.extend_from_slice(&[0x49, 0x89, 0x04, 0x0E]); // mov [r14 + rcx], rax
        emit_x64_mov_rax_u64(&mut b, sig_id);
        b.extend_from_slice(&[0x48, 0xB9]); // mov rcx, slot*16 + 8
        b.extend_from_slice(&((slot as u64) * 16 + 8).to_le_bytes());
        b.extend_from_slice(&[0x49, 0x89, 0x04, 0x0E]); // mov [r14 + rcx], rax
    }

    // Call Wasm entry function with vmctx in arg0 (rdi on SysV, rcx on Win64)
    if spec.os == NativeOs::Windows {
        b.extend_from_slice(&[0x48, 0x89, 0xD9]); // mov rcx, rbx
    } else {
        b.extend_from_slice(&[0x48, 0x89, 0xDF]); // mov rdi, rbx
    }
    let rip = cur_rip(&b);
    emit_x64_call_rel32(&mut b, rip, spec.entry_fn_vaddr);

    // Move exit code into arg0 (rdi on SysV, rcx on Win64)
    if spec.entry_returns_i32 {
        if spec.os == NativeOs::Windows {
            b.extend_from_slice(&[0x89, 0xC1]); // mov ecx, eax
        } else {
            b.extend_from_slice(&[0x89, 0xC7]); // mov edi, eax
        }
    } else if spec.os == NativeOs::Windows {
        b.extend_from_slice(&[0x31, 0xC9]); // xor ecx, ecx
    } else {
        b.extend_from_slice(&[0x31, 0xFF]); // xor edi, edi
    }

    let rip = cur_rip(&b);
    emit_x64_call_rel32(&mut b, rip, spec.os_exit_vaddr);
    b
}

// ============================================================================
// Low-level ARM64 & x86-64 Instruction Encoders (Zero External Dependencies)
// ============================================================================

fn emit_arm64_words(words: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(words.len() * 4);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

pub fn arm64_movz(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xD280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 0x1F)
}

pub fn arm64_movk(rd: u32, imm16: u16, hw: u32) -> u32 {
    0xF280_0000 | ((hw & 3) << 21) | ((imm16 as u32) << 5) | (rd & 0x1F)
}

pub fn emit_arm64_mov_u64(w: &mut Vec<u32>, rd: u32, val: u64) {
    w.push(arm64_movz(rd, (val & 0xFFFF) as u16, 0));
    if (val >> 16) & 0xFFFF != 0 {
        w.push(arm64_movk(rd, ((val >> 16) & 0xFFFF) as u16, 1));
    }
    if (val >> 32) & 0xFFFF != 0 {
        w.push(arm64_movk(rd, ((val >> 32) & 0xFFFF) as u16, 2));
    }
    if (val >> 48) & 0xFFFF != 0 {
        w.push(arm64_movk(rd, ((val >> 48) & 0xFFFF) as u16, 3));
    }
}

/// Emits `adrp rd, target_page` + `add rd, rd, #target_page_off` (works across +/- 4 GiB PIE!).
pub fn emit_arm64_adrp_add(w: &mut Vec<u32>, rd: u32, pc: u64, target: u64) {
    let pc_page = pc & !0xFFF;
    let target_page = target & !0xFFF;
    let delta_pages = ((target_page as i64) - (pc_page as i64)) >> 12;
    let immlo = (delta_pages & 0x3) as u32;
    let immhi = ((delta_pages >> 2) & 0x7_FFFF) as u32;
    let adrp = (1u32 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F);
    let page_off = (target & 0xFFF) as u32;
    let add = 0x9100_0000 | (page_off << 10) | ((rd & 0x1F) << 5) | (rd & 0x1F);
    w.push(adrp);
    w.push(add);
}

/// Emits `adrp rd, target_page` + `ldr rd, [rd, #target_page_off]` (loads 64-bit pointer from IAT).
pub fn emit_arm64_adrp_ldr(w: &mut Vec<u32>, rd: u32, pc: u64, target: u64) {
    let pc_page = pc & !0xFFF;
    let target_page = target & !0xFFF;
    let delta_pages = ((target_page as i64) - (pc_page as i64)) >> 12;
    let immlo = (delta_pages & 0x3) as u32;
    let immhi = ((delta_pages >> 2) & 0x7_FFFF) as u32;
    let adrp = (1u32 << 31) | (immlo << 29) | (0x10 << 24) | (immhi << 5) | (rd & 0x1F);
    let page_off_scaled = ((target & 0xFFF) / 8) as u32;
    let ldr = 0xF940_0000 | (page_off_scaled << 10) | ((rd & 0x1F) << 5) | (rd & 0x1F);
    w.push(adrp);
    w.push(ldr);
}

fn arm64_str_uimm(rt: u32, rn: u32, imm_scaled8: u32) -> u32 {
    0xF900_0000 | ((imm_scaled8 & 0xFFF) << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)
}

pub fn arm64_bl(pc: u64, target: u64) -> u32 {
    let delta = ((target as i64) - (pc as i64)) >> 2;
    0x9400_0000 | ((delta as u32) & 0x03FF_FFFF)
}

fn emit_x64_lea_rip(b: &mut Vec<u8>, reg_low3: u8, reg_ext: bool, cur_rip: u64, target: u64) {
    let rex = 0x48 | if reg_ext { 0x04 } else { 0 };
    let modrm = (reg_low3 << 3) | 0x05; // [rip + disp32]
    let next_rip = cur_rip + 7;
    let disp = (target as i64 - next_rip as i64) as i32;
    b.push(rex);
    b.push(0x8D);
    b.push(modrm);
    b.extend_from_slice(&disp.to_le_bytes());
}

fn emit_x64_mov_rax_u64(b: &mut Vec<u8>, val: u64) {
    b.extend_from_slice(&[0x48, 0xB8]);
    b.extend_from_slice(&val.to_le_bytes());
}

fn emit_x64_call_rel32(b: &mut Vec<u8>, cur_rip: u64, target: u64) {
    let next_rip = cur_rip + 5;
    let disp = (target as i64 - next_rip as i64) as i32;
    b.push(0xE8);
    b.extend_from_slice(&disp.to_le_bytes());
}
