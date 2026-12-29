//! Stage 4 (`solid-link/v1`): Pure-Rust Relocation Linker & Platform Executable Formatters.
//!
//! Consumes a versioned `MachineCodeUnitV1` from Stage 3 (`solid-isel-regalloc/v1`), lays out
//! `.text`, `.rodata`, `.data`, and `.bss`, emits OS syscall stubs + `_start` trampoline,
//! resolves ALL cross-function native relocations (`Aarch64Call26`, `X86CallPCRel4`, `X86PCRel4`,
//! `Abs8`), and formats the final runnable native binary (ELF64, Mach-O 64-bit, or PE32+).

use crate::elf64::{emit_elf64, plan_elf64_layout};
use crate::macho64::{emit_macho64, plan_macho64_layout};
use crate::pe64::{emit_pe64, plan_pe64_layout, PE_IMAGE_BASE};
use crate::pipeline::{
    ExecutableLinker, LinkConfigV1, LinkedBinaryV1, MachineCodeUnitV1, MachineRelocKindV1,
    NativeOs, RelocSymbolV1, StageVersionsV1, LINK_STAGE_VERSION,
};
use crate::syscalls::{
    emit_os_exit_stub, emit_os_write_stub, emit_start_trampoline, RodataCopyDesc,
    StartTrampolineSpec, VMCTX_SIZE,
};
use anyhow::{anyhow, bail, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub struct PlatformLinker;

impl ExecutableLinker for PlatformLinker {
    fn link(&self, unit: &MachineCodeUnitV1, cfg: &LinkConfigV1) -> Result<LinkedBinaryV1> {
        let arch = cfg.platform.arch();
        let os = cfg.platform.os();

        // 1. Validate & pack active data segments into .rodata (`SOLID-006`)
        let initial_mem_bytes = (unit.initial_mem_pages as u64).saturating_mul(65_536);
        let mut rodata = Vec::<u8>::new();
        let mut copy_descs = Vec::<RodataCopyDesc>::new();
        for seg in &unit.data_segments {
            let seg_end = (seg.mem_offset as u64)
                .checked_add(seg.bytes.len() as u64)
                .ok_or_else(|| anyhow!("active data segment offset overflow"))?;
            if seg_end > initial_mem_bytes {
                bail!(
                    "active data segment [{}..{}) exceeds initial linear memory ({} bytes)",
                    seg.mem_offset,
                    seg_end,
                    initial_mem_bytes
                );
            }
            if seg.bytes.is_empty() {
                continue;
            }
            while rodata.len() % 8 != 0 {
                rodata.push(0);
            }
            let rodata_offset = rodata.len() as u64;
            rodata.extend_from_slice(&seg.bytes);
            copy_descs.push(RodataCopyDesc {
                rodata_offset,
                mem_offset: seg.mem_offset as u64,
                len: seg.bytes.len() as u64,
            });
        }

        // 2. Pack .data = [VmCtx (48 bytes) | Globals (N * 8 bytes) | Table (T * 16 bytes: [fn_ptr, sig_id])]
        let mut data = vec![0u8; VMCTX_SIZE];
        let globals_off_in_data = data.len() as u64;
        for &g in &unit.globals_init {
            data.extend_from_slice(&g.to_le_bytes());
        }
        while data.len() % 8 != 0 {
            data.push(0);
        }
        let table_off_in_data = data.len() as u64;
        let table_len = unit.table_size as u64;
        data.resize(data.len() + (table_len as usize) * 16, 0);

        // 3. Linear memory in .bss (zero-demand-paged by OS!)
        let max_pages = unit.max_mem_pages.max(unit.initial_mem_pages).max(64).min(512);
        let bss_len = (max_pages as usize) * 65536;

        // 4. First pass: lay out `.text` = [compiled Wasm funcs | __os_write | __os_exit | _start]
        //    Because `_start` and Windows IAT stubs depend on final virtual addresses, we measure
        //    their exact byte lengths with placeholder addresses first, plan exact segment vaddrs,
        //    then re-emit `_start` and stubs with exact addresses (same length!) and patch relocs.
        let mut text = Vec::<u8>::new();
        let mut func_offsets = HashMap::<u32, u64>::new();

        for f in &unit.functions {
            let align = (f.align as usize).max(16);
            while text.len() % align != 0 {
                text.push(match arch {
                    crate::pipeline::NativeArch::Aarch64 => 0,
                    crate::pipeline::NativeArch::X86_64 => 0x90,
                });
            }
            func_offsets.insert(f.func_index, text.len() as u64);
            text.extend_from_slice(&f.code);
        }

        while text.len() % 16 != 0 {
            text.push(0);
        }
        let os_write_off = text.len() as u64;
        let write_stub_placeholder = emit_os_write_stub(arch, os, 0, 0);
        text.extend_from_slice(&write_stub_placeholder);

        while text.len() % 16 != 0 {
            text.push(0);
        }
        let os_exit_off = text.len() as u64;
        let exit_stub_placeholder = emit_os_exit_stub(arch, os, 0, 0);
        text.extend_from_slice(&exit_stub_placeholder);

        while text.len() % 16 != 0 {
            text.push(0);
        }
        let start_off = text.len() as u64;

        let entry_fn_off = *func_offsets
            .get(&unit.entry_func_index)
            .ok_or_else(|| anyhow!("entry function {} not found in machine code unit", unit.entry_func_index))?;

        let placeholder_table_inits: Vec<(u32, u64, u64)> = unit
            .table_elements
            .iter()
            .enumerate()
            .filter_map(|(i, &(slot, fidx))| {
                let sig_id = unit.table_element_sigs.get(i).copied().unwrap_or(1);
                func_offsets.get(&fidx).map(|&off| (slot, off, sig_id))
            })
            .collect();

        // Build placeholder _start with exact instruction count (note: arm64_mov_u64 depends on
        // immediate values, which are identical in placeholder vs final for copies/pages/table_len,
        // and adrp+add is always exactly 2 instructions regardless of address!).
        let placeholder_start = emit_start_trampoline(&StartTrampolineSpec {
            arch,
            os,
            start_vaddr: 0x1000,
            vmctx_vaddr: 0x2000,
            globals_vaddr: 0x2030,
            table_vaddr: 0x2060,
            table_len,
            bss_mem_vaddr: 0x4000,
            initial_mem_pages: unit.initial_mem_pages as u64,
            max_mem_pages: max_pages as u64,
            rodata_vaddr: 0x1800,
            copies: copy_descs.clone(),
            table_inits: placeholder_table_inits,
            entry_fn_vaddr: 0x1000,
            entry_returns_i32: unit.entry_returns_i32,
            os_exit_vaddr: 0x1000,
        });
        text.extend_from_slice(&placeholder_start);

        let solid_meta_json = serde_json::to_vec(&serde_json::json!({
            "solid_native": true,
            "app": cfg.app_name,
            "platform": cfg.platform.label(),
            "arch": arch.name(),
            "format": cfg.platform.format_name(),
            "stages": StageVersionsV1::default(),
            "optimizer": unit.opt_report.opt_level,
            "functions": unit.functions.len(),
        }))?;

        // 5. Plan exact virtual addresses for target platform executable format
        let (text_vaddr, rodata_vaddr, data_vaddr, bss_vaddr, win_iat_vaddr) = match os {
            NativeOs::Linux => {
                let l = plan_elf64_layout(text.len(), rodata.len(), data.len(), bss_len);
                (l.text_vaddr, l.rodata_vaddr, l.data_vaddr, l.bss_vaddr, 0)
            }
            NativeOs::Darwin => {
                let l = plan_macho64_layout(text.len(), rodata.len(), data.len(), bss_len);
                (l.text_vaddr, l.rodata_vaddr, l.data_vaddr, l.bss_vaddr, 0)
            }
            NativeOs::Windows => {
                let l = plan_pe64_layout(text.len(), rodata.len(), data.len(), bss_len, solid_meta_json.len());
                (
                    PE_IMAGE_BASE + l.text_rva,
                    PE_IMAGE_BASE + l.rodata_rva,
                    PE_IMAGE_BASE + l.data_rva,
                    PE_IMAGE_BASE + l.bss_rva,
                    PE_IMAGE_BASE + l.iat_rva,
                )
            }
        };

        // 6. Re-emit OS syscall stubs and _start with exact final virtual addresses
        let real_write = emit_os_write_stub(arch, os, text_vaddr + os_write_off, win_iat_vaddr);
        if real_write.len() != write_stub_placeholder.len() {
            bail!("internal linker error: write stub size changed during finalization");
        }
        text[os_write_off as usize..os_write_off as usize + real_write.len()]
            .copy_from_slice(&real_write);

        let real_exit = emit_os_exit_stub(arch, os, text_vaddr + os_exit_off, win_iat_vaddr);
        if real_exit.len() != exit_stub_placeholder.len() {
            bail!("internal linker error: exit stub size changed during finalization");
        }
        text[os_exit_off as usize..os_exit_off as usize + real_exit.len()]
            .copy_from_slice(&real_exit);

        let real_table_inits: Vec<(u32, u64, u64)> = unit
            .table_elements
            .iter()
            .enumerate()
            .filter_map(|(i, &(slot, fidx))| {
                let sig_id = unit.table_element_sigs.get(i).copied().unwrap_or(1);
                func_offsets
                    .get(&fidx)
                    .map(|&off| (slot, text_vaddr + off, sig_id))
            })
            .collect();

        let real_start = emit_start_trampoline(&StartTrampolineSpec {
            arch,
            os,
            start_vaddr: text_vaddr + start_off,
            vmctx_vaddr: data_vaddr,
            globals_vaddr: data_vaddr + globals_off_in_data,
            table_vaddr: data_vaddr + table_off_in_data,
            table_len,
            bss_mem_vaddr: bss_vaddr,
            initial_mem_pages: unit.initial_mem_pages as u64,
            max_mem_pages: max_pages as u64,
            rodata_vaddr,
            copies: copy_descs,
            table_inits: real_table_inits,
            entry_fn_vaddr: text_vaddr + entry_fn_off,
            entry_returns_i32: unit.entry_returns_i32,
            os_exit_vaddr: text_vaddr + os_exit_off,
        });
        if real_start.len() != placeholder_start.len() {
            bail!(
                "internal linker error: _start size changed ({} -> {})",
                placeholder_start.len(),
                real_start.len()
            );
        }
        text[start_off as usize..start_off as usize + real_start.len()]
            .copy_from_slice(&real_start);

        // 7. Patch ALL cross-function relocations inside compiled Wasm functions!
        for f in &unit.functions {
            let fn_base_off = func_offsets[&f.func_index] as usize;
            for r in &f.relocs {
                let patch_off = fn_base_off + r.offset as usize;
                let patch_vaddr = text_vaddr + patch_off as u64;
                let target_vaddr = match r.target {
                    RelocSymbolV1::Func(idx) => {
                        let off = *func_offsets
                            .get(&idx)
                            .ok_or_else(|| anyhow!("unresolved call target func #{idx}"))?;
                        text_vaddr + off
                    }
                    RelocSymbolV1::OsWrite => text_vaddr + os_write_off,
                    RelocSymbolV1::OsExit => text_vaddr + os_exit_off,
                };
                let effective_target = (target_vaddr as i64).wrapping_add(r.addend);
                match r.kind {
                    MachineRelocKindV1::Aarch64Call26 => {
                        let delta = effective_target - (patch_vaddr as i64);
                        if delta % 4 != 0 {
                            bail!("unaligned AArch64Call26 target delta {delta}");
                        }
                        let imm26 = ((delta >> 2) as u32) & 0x03FF_FFFF;
                        let orig = u32::from_le_bytes(text[patch_off..patch_off + 4].try_into()?);
                        let patched = (orig & 0xFC00_0000) | imm26;
                        text[patch_off..patch_off + 4].copy_from_slice(&patched.to_le_bytes());
                    }
                    MachineRelocKindV1::X86CallPCRel4 | MachineRelocKindV1::X86PCRel4 => {
                        // Cranelift's addend for X86CallPCRel4 is typically -4 (relative to patch site)
                        let disp = effective_target - (patch_vaddr as i64);
                        let disp32 = i32::try_from(disp)
                            .map_err(|_| anyhow!("x86-64 PC-relative displacement overflow: {disp}"))?;
                        text[patch_off..patch_off + 4].copy_from_slice(&disp32.to_le_bytes());
                    }
                    MachineRelocKindV1::Abs8 => {
                        text[patch_off..patch_off + 8]
                            .copy_from_slice(&(effective_target as u64).to_le_bytes());
                    }
                }
            }
        }

        // 8. Assemble final platform executable format!
        let bytes = match os {
            NativeOs::Linux => {
                let l = plan_elf64_layout(text.len(), rodata.len(), data.len(), bss_len);
                emit_elf64(arch, &l, start_off, &text, &rodata, &data, &solid_meta_json)
            }
            NativeOs::Darwin => {
                let l = plan_macho64_layout(text.len(), rodata.len(), data.len(), bss_len);
                emit_macho64(
                    arch,
                    &l,
                    start_off,
                    &text,
                    &rodata,
                    &data,
                    &cfg.app_name,
                    &solid_meta_json,
                )
            }
            NativeOs::Windows => {
                let l = plan_pe64_layout(
                    text.len(),
                    rodata.len(),
                    data.len(),
                    bss_len,
                    solid_meta_json.len(),
                );
                emit_pe64(arch, &l, start_off, &text, &rodata, &data, &solid_meta_json)
            }
        };

        let sha256 = hex::encode(Sha256::digest(&bytes));
        Ok(LinkedBinaryV1 {
            stage_version: LINK_STAGE_VERSION.to_string(),
            platform: cfg.platform.label().to_string(),
            arch: arch.name().to_string(),
            format: cfg.platform.format_name().to_string(),
            optimizer: format!("cranelift-egraph-{}", unit.opt_report.opt_level),
            stage_versions: StageVersionsV1::default(),
            entry_vaddr: text_vaddr + start_off,
            text_bytes: text.len(),
            total_bytes: bytes.len(),
            functions_compiled: unit.functions.len(),
            sha256,
            bytes,
        })
    }
}
