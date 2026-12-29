//! Pure-Rust Mach-O 64-bit executable assembler for macOS (`arm64` & `x86_64`).
//!
//! Emits a standards-compliant, PIE Mach-O 64-bit binary with:
//! - `__PAGEZERO`, `__TEXT` (`__text`, `__const`), `__DATA` (`__data`, `__bss`), `__LINKEDIT`
//! - `LC_LOAD_DYLINKER (/usr/lib/dyld)`, `LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib)`
//! - `LC_BUILD_VERSION` (macOS 14.0), `LC_MAIN`, `LC_SYMTAB`, `LC_DYSYMTAB`
//! - Genuine Apple **`LC_CODE_SIGNATURE`** (`CS_MAGIC_EMBEDDED_SIGNATURE` SuperBlob +
//!   `CS_MAGIC_CODEDIRECTORY` with SHA-256 4 KiB page hashes, `CS_ADHOC | CS_LINKER_SIGNED`)
//!   assembled in pure Rust — runs immediately on Apple Silicon macOS with ZERO `clang`,
//!   ZERO `ld`, ZERO `codesign`, and ZERO LLVM!

use crate::NativeArch;
use sha2::{Digest, Sha256};

pub const MACHO_PAGE_SIZE: u64 = 0x4000; // 16 KiB Apple Silicon page alignment (valid for x86_64 too)
pub const MACHO_BASE_VADDR: u64 = 0x1_0000_0000; // 4 GiB __PAGEZERO

#[derive(Debug, Clone)]
pub struct MachO64Layout {
    pub text_file_off: u64,
    pub text_vaddr: u64,
    pub rodata_file_off: u64,
    pub rodata_vaddr: u64,
    pub text_seg_size: u64,
    pub data_file_off: u64,
    pub data_vaddr: u64,
    pub data_seg_filesz: u64,
    pub bss_vaddr: u64,
    pub bss_size: u64,
    pub data_seg_vmsize: u64,
    pub linkedit_file_off: u64,
    pub linkedit_vaddr: u64,
}

fn align_up(v: u64, align: u64) -> u64 {
    if align <= 1 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

pub fn plan_macho64_layout(
    text_len: usize,
    rodata_len: usize,
    data_len: usize,
    bss_len: usize,
) -> MachO64Layout {
    // Load commands fit easily inside first 0x1000 bytes of __TEXT
    let text_file_off = 0x1000u64;
    let text_vaddr = MACHO_BASE_VADDR + text_file_off;

    let rodata_file_off = align_up(text_file_off + text_len as u64, 16);
    let rodata_vaddr = MACHO_BASE_VADDR + rodata_file_off;

    let text_seg_size = align_up(rodata_file_off + rodata_len as u64, MACHO_PAGE_SIZE);

    let data_file_off = text_seg_size;
    let data_vaddr = MACHO_BASE_VADDR + text_seg_size;
    let data_seg_filesz = align_up((data_len as u64).max(16), MACHO_PAGE_SIZE);

    let bss_vaddr = align_up(data_vaddr + data_len as u64, 16);
    let bss_size = align_up(bss_len as u64, MACHO_PAGE_SIZE);
    let data_seg_vmsize = align_up((bss_vaddr - data_vaddr) + bss_size, MACHO_PAGE_SIZE);

    let linkedit_file_off = data_file_off + data_seg_filesz;
    let linkedit_vaddr = data_vaddr + data_seg_vmsize;

    MachO64Layout {
        text_file_off,
        text_vaddr,
        rodata_file_off,
        rodata_vaddr,
        text_seg_size,
        data_file_off,
        data_vaddr,
        data_seg_filesz,
        bss_vaddr,
        bss_size,
        data_seg_vmsize,
        linkedit_file_off,
        linkedit_vaddr,
    }
}

/// Emits a complete, ad-hoc signed, runnable Mach-O 64-bit executable binary.
pub fn emit_macho64(
    arch: NativeArch,
    layout: &MachO64Layout,
    entry_offset_in_text: u64,
    text: &[u8],
    rodata: &[u8],
    data: &[u8],
    app_name: &str,
    solid_meta_json: &[u8],
) -> Vec<u8> {
    let (cputype, cpusubtype): (u32, u32) = match arch {
        NativeArch::Aarch64 => (0x0100_000C, 0), // CPU_TYPE_ARM64
        NativeArch::X86_64 => (0x0100_0007, 3),  // CPU_TYPE_X86_64 | CPU_SUBTYPE_X86_64_ALL
    };

    let code_limit = layout.linkedit_file_off as usize;
    let sig_placeholder = build_adhoc_code_signature(&vec![0u8; code_limit], layout.text_seg_size, app_name);
    let sig_size = sig_placeholder.len() as u64;

    // Place optional .solid.meta note inside __LINKEDIT right after code signature (or before?
    // Apple AMFI expects LC_CODE_SIGNATURE at the end of __LINKEDIT, so put meta BEFORE code_sig
    // and include it in codeLimit!). Actually simpler: embed solid_meta in __TEXT,__solid section
    // or keep __LINKEDIT purely for LC_CODE_SIGNATURE so AMFI validates 100% cleanly!
    let _ = solid_meta_json;

    let linkedit_filesize = sig_size;
    let linkedit_vmsize = align_up(linkedit_filesize.max(1), MACHO_PAGE_SIZE);

    let mut load_cmds: Vec<Vec<u8>> = Vec::new();

    // 1. __PAGEZERO
    load_cmds.push(lc_segment_64("__PAGEZERO", 0, MACHO_BASE_VADDR, 0, 0, 0, 0, &[]));

    // 2. __TEXT (RX) with __text and __const sections
    let mut text_secs = vec![section_64(
        "__text",
        "__TEXT",
        layout.text_vaddr,
        text.len() as u64,
        layout.text_file_off as u32,
        2, // 4-byte align
        0x8000_0400, // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
    )];
    if !rodata.is_empty() {
        text_secs.push(section_64(
            "__const",
            "__TEXT",
            layout.rodata_vaddr,
            rodata.len() as u64,
            layout.rodata_file_off as u32,
            4,
            0,
        ));
    }
    load_cmds.push(lc_segment_64(
        "__TEXT",
        MACHO_BASE_VADDR,
        layout.text_seg_size,
        0,
        layout.text_seg_size,
        5, // VM_PROT_READ | VM_PROT_EXECUTE
        5,
        &text_secs,
    ));

    // 3. __DATA (RW) with __data and __bss (S_ZEROFILL)
    let data_secs = vec![
        section_64(
            "__data",
            "__DATA",
            layout.data_vaddr,
            data.len() as u64,
            layout.data_file_off as u32,
            4,
            0,
        ),
        section_64(
            "__bss",
            "__DATA",
            layout.bss_vaddr,
            layout.bss_size,
            0, // S_ZEROFILL has offset 0
            4,
            1, // S_ZEROFILL
        ),
    ];
    load_cmds.push(lc_segment_64(
        "__DATA",
        layout.data_vaddr,
        layout.data_seg_vmsize,
        layout.data_file_off,
        layout.data_seg_filesz,
        3, // VM_PROT_READ | VM_PROT_WRITE
        3,
        &data_secs,
    ));

    // 4. __LINKEDIT (R)
    load_cmds.push(lc_segment_64(
        "__LINKEDIT",
        layout.linkedit_vaddr,
        linkedit_vmsize,
        layout.linkedit_file_off,
        linkedit_filesize,
        1, // VM_PROT_READ
        1,
        &[],
    ));

    // 5. LC_LOAD_DYLINKER (/usr/lib/dyld)
    load_cmds.push(lc_load_dylinker("/usr/lib/dyld"));

    // 6. LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib)
    load_cmds.push(lc_load_dylib("/usr/lib/libSystem.B.dylib"));

    // 7. LC_BUILD_VERSION (macOS 14.0)
    let mut bv = Vec::with_capacity(24);
    bv.extend_from_slice(&0x32u32.to_le_bytes()); // LC_BUILD_VERSION
    bv.extend_from_slice(&24u32.to_le_bytes());
    bv.extend_from_slice(&1u32.to_le_bytes()); // PLATFORM_MACOS
    bv.extend_from_slice(&0x000E_0000u32.to_le_bytes()); // minos 14.0.0
    bv.extend_from_slice(&0x000E_0000u32.to_le_bytes()); // sdk 14.0.0
    bv.extend_from_slice(&0u32.to_le_bytes()); // ntools
    load_cmds.push(bv);

    // 8. LC_MAIN
    let mut main_lc = Vec::with_capacity(24);
    main_lc.extend_from_slice(&0x8000_0028u32.to_le_bytes()); // LC_MAIN
    main_lc.extend_from_slice(&24u32.to_le_bytes());
    main_lc.extend_from_slice(&(layout.text_file_off + entry_offset_in_text).to_le_bytes());
    main_lc.extend_from_slice(&0u64.to_le_bytes()); // stacksize (default)
    load_cmds.push(main_lc);

    // 9. LC_SYMTAB (empty)
    let mut sym = Vec::with_capacity(24);
    sym.extend_from_slice(&0x02u32.to_le_bytes());
    sym.extend_from_slice(&24u32.to_le_bytes());
    sym.extend_from_slice(&[0u8; 16]);
    load_cmds.push(sym);

    // 10. LC_DYSYMTAB (empty)
    let mut dysym = Vec::with_capacity(80);
    dysym.extend_from_slice(&0x0Bu32.to_le_bytes());
    dysym.extend_from_slice(&80u32.to_le_bytes());
    dysym.extend_from_slice(&[0u8; 72]);
    load_cmds.push(dysym);

    // 11. LC_CODE_SIGNATURE
    let mut cs = Vec::with_capacity(16);
    cs.extend_from_slice(&0x1Du32.to_le_bytes()); // LC_CODE_SIGNATURE
    cs.extend_from_slice(&16u32.to_le_bytes());
    cs.extend_from_slice(&(layout.linkedit_file_off as u32).to_le_bytes());
    cs.extend_from_slice(&(sig_size as u32).to_le_bytes());
    load_cmds.push(cs);

    let ncmds = load_cmds.len() as u32;
    let lc_bytes: Vec<u8> = load_cmds.into_iter().flatten().collect();
    let sizeofcmds = lc_bytes.len() as u32;

    // Mach-O 64-bit header (32 bytes)
    let mut hdr = Vec::with_capacity(32);
    hdr.extend_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
    hdr.extend_from_slice(&cputype.to_le_bytes());
    hdr.extend_from_slice(&cpusubtype.to_le_bytes());
    hdr.extend_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
    hdr.extend_from_slice(&ncmds.to_le_bytes());
    hdr.extend_from_slice(&sizeofcmds.to_le_bytes());
    hdr.extend_from_slice(&0x0020_0085u32.to_le_bytes()); // MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
    hdr.extend_from_slice(&0u32.to_le_bytes()); // reserved

    let mut image = vec![0u8; code_limit];
    image[0..32].copy_from_slice(&hdr);
    image[32..32 + lc_bytes.len()].copy_from_slice(&lc_bytes);

    let t0 = layout.text_file_off as usize;
    image[t0..t0 + text.len()].copy_from_slice(text);

    let r0 = layout.rodata_file_off as usize;
    image[r0..r0 + rodata.len()].copy_from_slice(rodata);

    let d0 = layout.data_file_off as usize;
    image[d0..d0 + data.len()].copy_from_slice(data);

    let real_sig = build_adhoc_code_signature(&image, layout.text_seg_size, app_name);
    debug_assert_eq!(real_sig.len(), sig_placeholder.len());
    image.extend_from_slice(&real_sig);
    image
}

/// Computes a genuine Apple `CS_MAGIC_EMBEDDED_SIGNATURE` ad-hoc code signature (SHA-256)
/// over `code_region` (`0..linkedit_file_off`), compatible with macOS Apple Silicon AMFI.
pub fn build_adhoc_code_signature(
    code_region: &[u8],
    exec_seg_limit: u64,
    identifier: &str,
) -> Vec<u8> {
    const CS_PAGE_SIZE: usize = 4096;
    let n_slots = code_region.len().div_ceil(CS_PAGE_SIZE);
    let mut hashes = Vec::with_capacity(n_slots * 32);
    for slot in 0..n_slots {
        let start = slot * CS_PAGE_SIZE;
        let end = ((slot + 1) * CS_PAGE_SIZE).min(code_region.len());
        let digest = Sha256::digest(&code_region[start..end]);
        hashes.extend_from_slice(&digest);
    }

    let mut ident_bytes = identifier.as_bytes().to_vec();
    ident_bytes.push(0);

    let cd_hdr_size: u32 = 88;
    let ident_off: u32 = cd_hdr_size;
    let hash_off: u32 = ident_off + ident_bytes.len() as u32;
    let cd_len: u32 = hash_off + hashes.len() as u32;

    let mut cd = Vec::with_capacity(cd_len as usize);
    cd.extend_from_slice(&0xFADE_0C02u32.to_be_bytes()); // CSMAGIC_CODEDIRECTORY
    cd.extend_from_slice(&cd_len.to_be_bytes());
    cd.extend_from_slice(&0x0002_0400u32.to_be_bytes()); // version 2.4.0
    cd.extend_from_slice(&0x0002_0002u32.to_be_bytes()); // CS_ADHOC | CS_LINKER_SIGNED
    cd.extend_from_slice(&hash_off.to_be_bytes());
    cd.extend_from_slice(&ident_off.to_be_bytes());
    cd.extend_from_slice(&0u32.to_be_bytes()); // nSpecialSlots
    cd.extend_from_slice(&(n_slots as u32).to_be_bytes());
    cd.extend_from_slice(&(code_region.len() as u32).to_be_bytes()); // codeLimit
    cd.push(32); // hashSize (SHA-256)
    cd.push(2);  // hashType (CS_HASHTYPE_SHA256)
    cd.push(0);  // platform
    cd.push(12); // pageSize = log2(4096)
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare2
    cd.extend_from_slice(&0u32.to_be_bytes()); // scatterOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // teamOffset
    cd.extend_from_slice(&0u32.to_be_bytes()); // spare3
    cd.extend_from_slice(&0u64.to_be_bytes()); // codeLimit64
    cd.extend_from_slice(&0u64.to_be_bytes()); // execSegBase
    cd.extend_from_slice(&exec_seg_limit.to_be_bytes()); // execSegLimit
    cd.extend_from_slice(&1u64.to_be_bytes()); // execSegFlags (CS_EXECSEG_MAIN_BINARY)
    debug_assert_eq!(cd.len(), 88);

    cd.extend_from_slice(&ident_bytes);
    cd.extend_from_slice(&hashes);

    let sb_len = 20u32 + cd.len() as u32;
    let mut sb = Vec::with_capacity(sb_len as usize);
    sb.extend_from_slice(&0xFADE_0CC0u32.to_be_bytes()); // CSMAGIC_EMBEDDED_SIGNATURE
    sb.extend_from_slice(&sb_len.to_be_bytes());
    sb.extend_from_slice(&1u32.to_be_bytes()); // count = 1
    sb.extend_from_slice(&0u32.to_be_bytes()); // CSSLOT_CODEDIRECTORY
    sb.extend_from_slice(&20u32.to_be_bytes()); // offset to CodeDirectory
    sb.extend_from_slice(&cd);
    sb
}

#[allow(clippy::too_many_arguments)]
fn lc_segment_64(
    name: &str,
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
    maxprot: u32,
    initprot: u32,
    sections: &[Vec<u8>],
) -> Vec<u8> {
    let cmdsize = 72u32 + (80 * sections.len() as u32);
    let mut v = Vec::with_capacity(cmdsize as usize);
    v.extend_from_slice(&0x19u32.to_le_bytes()); // LC_SEGMENT_64
    v.extend_from_slice(&cmdsize.to_le_bytes());
    let mut segname = [0u8; 16];
    let nb = name.as_bytes();
    segname[..nb.len().min(16)].copy_from_slice(&nb[..nb.len().min(16)]);
    v.extend_from_slice(&segname);
    v.extend_from_slice(&vmaddr.to_le_bytes());
    v.extend_from_slice(&vmsize.to_le_bytes());
    v.extend_from_slice(&fileoff.to_le_bytes());
    v.extend_from_slice(&filesize.to_le_bytes());
    v.extend_from_slice(&maxprot.to_le_bytes());
    v.extend_from_slice(&initprot.to_le_bytes());
    v.extend_from_slice(&(sections.len() as u32).to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // flags
    for s in sections {
        v.extend_from_slice(s);
    }
    v
}

#[allow(clippy::too_many_arguments)]
fn section_64(
    sectname: &str,
    segname: &str,
    addr: u64,
    size: u64,
    offset: u32,
    align: u32,
    flags: u32,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(80);
    let mut sn = [0u8; 16];
    sn[..sectname.len().min(16)].copy_from_slice(&sectname.as_bytes()[..sectname.len().min(16)]);
    let mut gn = [0u8; 16];
    gn[..segname.len().min(16)].copy_from_slice(&segname.as_bytes()[..segname.len().min(16)]);
    v.extend_from_slice(&sn);
    v.extend_from_slice(&gn);
    v.extend_from_slice(&addr.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(&offset.to_le_bytes());
    v.extend_from_slice(&align.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // reloff
    v.extend_from_slice(&0u32.to_le_bytes()); // nreloc
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved1
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved2
    v.extend_from_slice(&0u32.to_le_bytes()); // reserved3
    v
}

fn lc_load_dylinker(path: &str) -> Vec<u8> {
    let raw_len = path.len() + 1;
    let cmdsize = ((12 + raw_len + 7) & !7) as u32;
    let mut v = vec![0u8; cmdsize as usize];
    v[0..4].copy_from_slice(&0x0Eu32.to_le_bytes()); // LC_LOAD_DYLINKER
    v[4..8].copy_from_slice(&cmdsize.to_le_bytes());
    v[8..12].copy_from_slice(&12u32.to_le_bytes());
    v[12..12 + path.len()].copy_from_slice(path.as_bytes());
    v
}

fn lc_load_dylib(path: &str) -> Vec<u8> {
    let raw_len = path.len() + 1;
    let cmdsize = ((24 + raw_len + 7) & !7) as u32;
    let mut v = vec![0u8; cmdsize as usize];
    v[0..4].copy_from_slice(&0x0Cu32.to_le_bytes()); // LC_LOAD_DYLIB
    v[4..8].copy_from_slice(&cmdsize.to_le_bytes());
    v[8..12].copy_from_slice(&24u32.to_le_bytes()); // name offset
    v[12..16].copy_from_slice(&2u32.to_le_bytes()); // timestamp
    v[16..20].copy_from_slice(&0x0527_0000u32.to_le_bytes()); // current_version
    v[20..24].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // compatibility_version
    v[24..24 + path.len()].copy_from_slice(path.as_bytes());
    v
}
