//! Pure-Rust PE32+ (64-bit Windows Console) executable assembler (`x86_64` & `aarch64`).
//!
//! Emits a standards-compliant Windows PE32+ executable with:
//! - DOS `MZ` header & stub
//! - `PE\0\0` COFF header (`IMAGE_FILE_MACHINE_AMD64` or `IMAGE_FILE_MACHINE_ARM64`)
//! - Optional Header PE32+ (Console Subsystem, NX + DynamicBase)
//! - `.text` (native optimized machine code)
//! - `.rdata` (read-only data + `kernel32.dll` Import Directory Table / ILT / IAT for
//!   `GetStdHandle`, `WriteFile`, `ExitProcess`)
//! - `.data` (writable VmCtx + globals + zero-filled linear memory BSS)
//! - `.solid` (Solid metadata section)

use crate::NativeArch;

pub const PE_IMAGE_BASE: u64 = 0x0000_0001_4000_0000;
pub const PE_SECT_ALIGN: u64 = 0x1000;
pub const PE_FILE_ALIGN: u64 = 0x200;

#[derive(Debug, Clone)]
pub struct Pe64Layout {
    pub text_rva: u64,
    pub text_file_off: u64,
    pub text_raw_size: u64,
    pub rdata_rva: u64,
    pub rdata_file_off: u64,
    pub rodata_rva: u64,
    /// RVAs of the 3 kernel32.dll IAT function pointer slots:
    /// [0] = GetStdHandle, [1] = WriteFile, [2] = ExitProcess
    pub iat_rva: u64,
    pub idata_rva: u64,
    pub idata_size: u64,
    pub rdata_raw_size: u64,
    pub data_rva: u64,
    pub data_file_off: u64,
    pub data_raw_size: u64,
    pub bss_rva: u64,
    pub bss_size: u64,
    pub data_virt_size: u64,
    pub solid_rva: u64,
    pub solid_file_off: u64,
    pub solid_raw_size: u64,
    pub size_of_image: u64,
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

pub fn plan_pe64_layout(
    text_len: usize,
    rodata_len: usize,
    data_len: usize,
    bss_len: usize,
    solid_meta_len: usize,
) -> Pe64Layout {
    let headers_raw = PE_FILE_ALIGN; // 0x200 (fits DOS + PE + OptHdr + 4 sections)
    let text_rva = PE_SECT_ALIGN;
    let text_file_off = headers_raw;
    let text_raw_size = align_up((text_len as u64).max(1), PE_FILE_ALIGN);
    let text_virt_span = align_up((text_len as u64).max(1), PE_SECT_ALIGN);

    // .rdata holds:
    //   [0..0x20]   IAT (3 x u64 + null u64 = 32 bytes)
    //   [0x20..0x100] Import Directory Table + ILT + Hint/Name entries + "KERNEL32.dll"
    //   [0x100..]   rodata payload
    let rdata_rva = text_rva + text_virt_span;
    let rdata_file_off = text_file_off + text_raw_size;
    let iat_rva = rdata_rva;
    let idata_rva = rdata_rva + 0x20;
    let idata_size = 40; // 2 descriptors (KERNEL32 + null)
    let rodata_rva = rdata_rva + 0x100;
    let rdata_virt_len = 0x100 + rodata_len as u64;
    let rdata_raw_size = align_up(rdata_virt_len, PE_FILE_ALIGN);
    let rdata_virt_span = align_up(rdata_virt_len, PE_SECT_ALIGN);

    let data_rva = rdata_rva + rdata_virt_span;
    let data_file_off = rdata_file_off + rdata_raw_size;
    let data_raw_size = align_up((data_len as u64).max(16), PE_FILE_ALIGN);
    let bss_rva = align_up(data_rva + data_len as u64, 16);
    let bss_size = align_up(bss_len as u64, PE_SECT_ALIGN);
    let data_virt_size = (bss_rva - data_rva) + bss_size;
    let data_virt_span = align_up(data_virt_size, PE_SECT_ALIGN);

    let solid_rva = data_rva + data_virt_span;
    let solid_file_off = data_file_off + data_raw_size;
    let solid_raw_size = align_up((solid_meta_len as u64).max(1), PE_FILE_ALIGN);
    let solid_virt_span = align_up((solid_meta_len as u64).max(1), PE_SECT_ALIGN);

    let size_of_image = solid_rva + solid_virt_span;

    Pe64Layout {
        text_rva,
        text_file_off,
        text_raw_size,
        rdata_rva,
        rdata_file_off,
        rodata_rva,
        iat_rva,
        idata_rva,
        idata_size,
        rdata_raw_size,
        data_rva,
        data_file_off,
        data_raw_size,
        bss_rva,
        bss_size,
        data_virt_size,
        solid_rva,
        solid_file_off,
        solid_raw_size,
        size_of_image,
    }
}

pub fn emit_pe64(
    arch: NativeArch,
    layout: &Pe64Layout,
    entry_offset_in_text: u64,
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    solid_meta_json: &[u8],
) -> Vec<u8> {
    let machine: u16 = match arch {
        NativeArch::X86_64 => 0x8664,  // IMAGE_FILE_MACHINE_AMD64
        NativeArch::Aarch64 => 0xAA64, // IMAGE_FILE_MACHINE_ARM64
    };

    let total_file_size = (layout.solid_file_off + layout.solid_raw_size) as usize;
    let mut out = vec![0u8; total_file_size];

    // 1. DOS Header (64 bytes, e_lfanew = 0x40)
    out[0..2].copy_from_slice(b"MZ");
    write_u32(&mut out, 0x3C, 0x40);

    // 2. PE Signature + COFF File Header (at 0x40)
    out[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    write_u16(&mut out, coff, machine);
    write_u16(&mut out, coff + 2, 4); // NumberOfSections (.text, .rdata, .data, .solid)
    write_u32(&mut out, coff + 4, 0); // TimeDateStamp
    write_u32(&mut out, coff + 8, 0); // PointerToSymbolTable
    write_u32(&mut out, coff + 12, 0); // NumberOfSymbols
    write_u16(&mut out, coff + 16, 240); // SizeOfOptionalHeader (PE32+ = 240)
    write_u16(&mut out, coff + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // 3. Optional Header PE32+ (240 bytes at 0x58)
    let opt = coff + 20;
    write_u16(&mut out, opt, 0x020B); // PE32+ magic
    out[opt + 2] = 1; // MajorLinkerVersion
    write_u32(&mut out, opt + 4, layout.text_raw_size as u32);
    write_u32(&mut out, opt + 8, (layout.rdata_raw_size + layout.data_raw_size) as u32);
    write_u32(&mut out, opt + 12, layout.bss_size as u32);
    write_u32(&mut out, opt + 16, (layout.text_rva + entry_offset_in_text) as u32); // AddressOfEntryPoint
    write_u32(&mut out, opt + 20, layout.text_rva as u32); // BaseOfCode
    write_u64(&mut out, opt + 24, PE_IMAGE_BASE);
    write_u32(&mut out, opt + 32, PE_SECT_ALIGN as u32);
    write_u32(&mut out, opt + 36, PE_FILE_ALIGN as u32);
    write_u16(&mut out, opt + 40, 6); // MajorOperatingSystemVersion (6.0+)
    write_u16(&mut out, opt + 48, 6); // MajorSubsystemVersion (6.0+)
    write_u32(&mut out, opt + 56, layout.size_of_image as u32);
    write_u32(&mut out, opt + 60, PE_FILE_ALIGN as u32); // SizeOfHeaders
    write_u16(&mut out, opt + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI (Console)
    write_u16(&mut out, opt + 70, 0x8160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT | TERMINAL_SERVER_AWARE
    write_u64(&mut out, opt + 72, 0x10_0000); // SizeOfStackReserve (1 MiB)
    write_u64(&mut out, opt + 80, 0x1_0000);  // SizeOfStackCommit (64 KiB)
    write_u64(&mut out, opt + 88, 0x10_0000); // SizeOfHeapReserve
    write_u64(&mut out, opt + 96, 0x1_0000);  // SizeOfHeapCommit
    write_u32(&mut out, opt + 108, 16); // NumberOfRvaAndSizes

    // Data Directory [1]: Import Table
    write_u32(&mut out, opt + 112 + 8, layout.idata_rva as u32);
    write_u32(&mut out, opt + 112 + 12, layout.idata_size as u32);
    // Data Directory [12]: IAT
    write_u32(&mut out, opt + 112 + 12 * 8, layout.iat_rva as u32);
    write_u32(&mut out, opt + 112 + 12 * 8 + 4, 32);

    // 4. Section Table (4 * 40 bytes starting at opt + 240 = 0x148)
    let sec = opt + 240;
    write_pe_section(&mut out, sec, ".text", text.len() as u32, layout.text_rva as u32, layout.text_raw_size as u32, layout.text_file_off as u32, 0x6000_0020);
    write_pe_section(&mut out, sec + 40, ".rdata", (0x100 + rodata.len()) as u32, layout.rdata_rva as u32, layout.rdata_raw_size as u32, layout.rdata_file_off as u32, 0x4000_0040);
    write_pe_section(&mut out, sec + 80, ".data", layout.data_virt_size as u32, layout.data_rva as u32, layout.data_raw_size as u32, layout.data_file_off as u32, 0xC000_0040);
    write_pe_section(&mut out, sec + 120, ".solid", solid_meta_json.len() as u32, layout.solid_rva as u32, layout.solid_raw_size as u32, layout.solid_file_off as u32, 0x4000_0040);

    // 5. Write .text
    let t0 = layout.text_file_off as usize;
    out[t0..t0 + text.len()].copy_from_slice(text);

    // 6. Write .rdata (IAT + Import Directory + ILT + Hint/Name + rodata)
    let rd = layout.rdata_file_off as usize;
    let ilt_off = 0x48usize; // right after 2 x 20-byte Import Descriptors (0x20..0x48)
    let dll_name_off = 0x68usize;
    let hn0_off = 0x80usize; // GetStdHandle
    let hn1_off = 0x94usize; // WriteFile
    let hn2_off = 0xA4usize; // ExitProcess

    // Import Descriptor for KERNEL32.dll at rd + 0x20
    write_u32(&mut out, rd + 0x20, (layout.rdata_rva + ilt_off as u64) as u32); // OriginalFirstThunk (ILT)
    write_u32(&mut out, rd + 0x20 + 12, (layout.rdata_rva + dll_name_off as u64) as u32); // Name
    write_u32(&mut out, rd + 0x20 + 16, layout.iat_rva as u32); // FirstThunk (IAT)

    // Populate ILT (at rd + ilt_off) and IAT (at rd + 0x00) identically
    for (idx, hn_off) in [hn0_off, hn1_off, hn2_off].into_iter().enumerate() {
        let rva = layout.rdata_rva + hn_off as u64;
        write_u64(&mut out, rd + idx * 8, rva);
        write_u64(&mut out, rd + ilt_off + idx * 8, rva);
    }

    // DLL name & Hint/Name entries
    out[rd + dll_name_off..rd + dll_name_off + 12].copy_from_slice(b"KERNEL32.dll");
    out[rd + hn0_off + 2..rd + hn0_off + 2 + 12].copy_from_slice(b"GetStdHandle");
    out[rd + hn1_off + 2..rd + hn1_off + 2 + 9].copy_from_slice(b"WriteFile");
    out[rd + hn2_off + 2..rd + hn2_off + 2 + 11].copy_from_slice(b"ExitProcess");

    // Copy rodata at rd + 0x100
    out[rd + 0x100..rd + 0x100 + rodata.len()].copy_from_slice(rodata);

    // 7. Write .data
    let d0 = layout.data_file_off as usize;
    out[d0..d0 + data.len()].copy_from_slice(data);

    // 8. Write .solid
    let s0 = layout.solid_file_off as usize;
    out[s0..s0 + solid_meta_json.len()].copy_from_slice(solid_meta_json);

    out
}

#[allow(clippy::too_many_arguments)]
fn write_pe_section(
    buf: &mut [u8],
    off: usize,
    name: &str,
    virtual_size: u32,
    virtual_addr: u32,
    raw_size: u32,
    raw_ptr: u32,
    chars: u32,
) {
    let mut n = [0u8; 8];
    n[..name.len().min(8)].copy_from_slice(&name.as_bytes()[..name.len().min(8)]);
    buf[off..off + 8].copy_from_slice(&n);
    write_u32(buf, off + 8, virtual_size);
    write_u32(buf, off + 12, virtual_addr);
    write_u32(buf, off + 16, raw_size);
    write_u32(buf, off + 20, raw_ptr);
    write_u32(buf, off + 36, chars);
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
