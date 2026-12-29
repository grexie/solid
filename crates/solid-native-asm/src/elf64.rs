//! Pure-Rust ELF64 executable assembler for Linux (`aarch64` & `x86_64`).
//!
//! Produces a self-contained, statically-linked, zero-dependency 64-bit ELF executable
//! (`ET_EXEC`, `PT_LOAD` RX + `PT_LOAD` RW + `PT_GNU_STACK`) that runs directly on Linux
//! kernels (including `FROM scratch` containers) with no libc, no linker, and no LLVM.

use crate::NativeArch;

pub const ELF_PAGE_SIZE: u64 = 0x1000;
pub const ELF_BASE_VADDR: u64 = 0x0040_0000;

/// Layout of segments in our assembled ELF64 executable.
#[derive(Debug, Clone)]
pub struct Elf64Layout {
    pub text_file_off: u64,
    pub text_vaddr: u64,
    pub rodata_file_off: u64,
    pub rodata_vaddr: u64,
    pub data_file_off: u64,
    pub data_vaddr: u64,
    pub bss_vaddr: u64,
    pub bss_size: u64,
}

pub fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

/// Computes exact virtual addresses and file offsets BEFORE assembling PIC/PC-relative references.
pub fn plan_elf64_layout(
    text_len: usize,
    rodata_len: usize,
    data_len: usize,
    bss_len: usize,
) -> Elf64Layout {
    // ELF header (64) + 3 program headers (3 * 56 = 168) = 232 bytes -> code starts at 0x1000
    let text_file_off = ELF_PAGE_SIZE;
    let text_vaddr = ELF_BASE_VADDR + text_file_off;

    let rodata_file_off = align_up(text_file_off + text_len as u64, 16);
    let rodata_vaddr = ELF_BASE_VADDR + rodata_file_off;

    let rx_end_file = rodata_file_off + rodata_len as u64;
    let data_file_off = align_up(rx_end_file, ELF_PAGE_SIZE);
    // Separate page for RW segment (p_offset % 0x1000 == p_vaddr % 0x1000)
    let data_vaddr = ELF_BASE_VADDR + data_file_off + ELF_PAGE_SIZE;

    let bss_vaddr = align_up(data_vaddr + data_len as u64, 16);
    let bss_size = align_up(bss_len as u64, ELF_PAGE_SIZE);

    Elf64Layout {
        text_file_off,
        text_vaddr,
        rodata_file_off,
        rodata_vaddr,
        data_file_off,
        data_vaddr,
        bss_vaddr,
        bss_size,
    }
}

/// Emits a complete, runnable ELF64 executable binary.
pub fn emit_elf64(
    arch: NativeArch,
    layout: &Elf64Layout,
    entry_offset_in_text: u64,
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    solid_meta_json: &[u8],
) -> Vec<u8> {
    let e_machine: u16 = match arch {
        NativeArch::Aarch64 => 183, // EM_AARCH64
        NativeArch::X86_64 => 62,   // EM_X86_64
    };

    let entry_vaddr = layout.text_vaddr + entry_offset_in_text;
    let rx_filesz = layout.rodata_file_off + rodata.len() as u64;
    let rw_filesz = data.len() as u64;
    let rw_memsz = (layout.bss_vaddr - layout.data_vaddr) + layout.bss_size;

    // Build section header string table
    let mut shstrtab = Vec::<u8>::new();
    let mut add_str = |s: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        off
    };
    let _s_null = add_str("");
    let s_text = add_str(".text");
    let s_rodata = add_str(".rodata");
    let s_data = add_str(".data");
    let s_bss = add_str(".bss");
    let s_meta = add_str(".solid.meta");
    let s_shstrtab = add_str(".shstrtab");

    let meta_file_off = align_up(layout.data_file_off + rw_filesz, 8);
    let shstrtab_file_off = align_up(meta_file_off + solid_meta_json.len() as u64, 8);
    let shdr_file_off = align_up(shstrtab_file_off + shstrtab.len() as u64, 8);

    const NUM_PHDRS: u16 = 3;
    const NUM_SHDRS: u16 = 7;

    let total_size = shdr_file_off as usize + (NUM_SHDRS as usize) * 64;
    let mut out = vec![0u8; total_size];

    // 1. Elf64_Ehdr (64 bytes)
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    out[7] = 0; // ELFOSABI_NONE
    write_u16(&mut out, 16, 2); // ET_EXEC
    write_u16(&mut out, 18, e_machine);
    write_u32(&mut out, 20, 1); // EV_CURRENT
    write_u64(&mut out, 24, entry_vaddr);
    write_u64(&mut out, 32, 64); // e_phoff
    write_u64(&mut out, 40, shdr_file_off); // e_shoff
    write_u32(&mut out, 48, 0); // e_flags
    write_u16(&mut out, 52, 64); // e_ehsize
    write_u16(&mut out, 54, 56); // e_phentsize
    write_u16(&mut out, 56, NUM_PHDRS);
    write_u16(&mut out, 58, 64); // e_shentsize
    write_u16(&mut out, 60, NUM_SHDRS);
    write_u16(&mut out, 62, 6); // e_shstrndx = index 6 (.shstrtab)

    // 2. Program Headers (3 * 56 bytes at offset 64)
    // PHDR 0: PT_LOAD (RX) covering headers + .text + .rodata
    write_phdr(
        &mut out,
        64,
        1, // PT_LOAD
        5, // PF_R | PF_X
        0,
        ELF_BASE_VADDR,
        rx_filesz,
        rx_filesz,
        ELF_PAGE_SIZE,
    );
    // PHDR 1: PT_LOAD (RW) covering .data + .bss (linear memory & globals)
    write_phdr(
        &mut out,
        64 + 56,
        1, // PT_LOAD
        6, // PF_R | PF_W
        layout.data_file_off,
        layout.data_vaddr,
        rw_filesz,
        rw_memsz.max(rw_filesz),
        ELF_PAGE_SIZE,
    );
    // PHDR 2: PT_GNU_STACK (RW, non-executable stack)
    write_phdr(
        &mut out,
        64 + 112,
        0x6474_E551, // PT_GNU_STACK
        6,           // PF_R | PF_W
        0,
        0,
        0,
        0,
        16,
    );

    // 3. Copy section payloads
    let t0 = layout.text_file_off as usize;
    out[t0..t0 + text.len()].copy_from_slice(text);

    let r0 = layout.rodata_file_off as usize;
    out[r0..r0 + rodata.len()].copy_from_slice(rodata);

    let d0 = layout.data_file_off as usize;
    out[d0..d0 + data.len()].copy_from_slice(data);

    let m0 = meta_file_off as usize;
    out[m0..m0 + solid_meta_json.len()].copy_from_slice(solid_meta_json);

    let s0 = shstrtab_file_off as usize;
    out[s0..s0 + shstrtab.len()].copy_from_slice(&shstrtab);

    // 4. Section Headers (7 * 64 bytes)
    let sh0 = shdr_file_off as usize;
    // [0] SHT_NULL (already zeroed)
    // [1] .text
    write_shdr(&mut out, sh0 + 64, s_text, 1, 0x6, layout.text_vaddr, layout.text_file_off, text.len() as u64, 16);
    // [2] .rodata
    write_shdr(&mut out, sh0 + 128, s_rodata, 1, 0x2, layout.rodata_vaddr, layout.rodata_file_off, rodata.len() as u64, 16);
    // [3] .data
    write_shdr(&mut out, sh0 + 192, s_data, 1, 0x3, layout.data_vaddr, layout.data_file_off, data.len() as u64, 16);
    // [4] .bss (SHT_NOBITS = 8)
    write_shdr(&mut out, sh0 + 256, s_bss, 8, 0x3, layout.bss_vaddr, layout.data_file_off + rw_filesz, layout.bss_size, 16);
    // [5] .solid.meta (SHT_PROGBITS = 1, non-alloc)
    write_shdr(&mut out, sh0 + 320, s_meta, 1, 0x0, 0, meta_file_off, solid_meta_json.len() as u64, 8);
    // [6] .shstrtab (SHT_STRTAB = 3)
    write_shdr(&mut out, sh0 + 384, s_shstrtab, 3, 0x0, 0, shstrtab_file_off, shstrtab.len() as u64, 1);

    out
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    buf: &mut [u8],
    off: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
) {
    write_u32(buf, off, p_type);
    write_u32(buf, off + 4, p_flags);
    write_u64(buf, off + 8, p_offset);
    write_u64(buf, off + 16, p_vaddr);
    write_u64(buf, off + 24, p_vaddr); // p_paddr
    write_u64(buf, off + 32, p_filesz);
    write_u64(buf, off + 40, p_memsz);
    write_u64(buf, off + 48, p_align);
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(
    buf: &mut [u8],
    off: usize,
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) {
    write_u32(buf, off, sh_name);
    write_u32(buf, off + 4, sh_type);
    write_u64(buf, off + 8, sh_flags);
    write_u64(buf, off + 16, sh_addr);
    write_u64(buf, off + 24, sh_offset);
    write_u64(buf, off + 32, sh_size);
    write_u32(buf, off + 40, 0); // sh_link
    write_u32(buf, off + 44, 0); // sh_info
    write_u64(buf, off + 48, sh_addralign);
    write_u64(buf, off + 56, 0); // sh_entsize
}

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn write_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
