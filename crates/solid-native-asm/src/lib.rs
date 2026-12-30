//! Zero-LLVM pure-Rust optimizing native machine-code compiler & platform executable assembler
//! for Solid (`solid pkg` + `pkg-<platform>.solid-plugin`).
//!
//! Versioned pipeline stages:
//! 1. Core Wasm extraction from `.solid` envelopes, WASI P2 components, or raw `.wasm`
//! 2. `solid-opt/v1`: Cranelift SSA e-graph mid-end optimization (`OptLevel::Speed`)
//! 3. `solid-isel-regalloc/v1`: Cranelift ISLE instruction selection & `regalloc2` register allocation
//! 4. `solid-link/v1`: Pure-Rust cross-function relocation linker + ELF64 / Mach-O 64-bit / PE32+
//!    executable format assembly (including ad-hoc Apple Silicon `LC_CODE_SIGNATURE`).

pub mod elf64;
pub mod linker;
pub mod macho64;
pub mod pe64;
pub mod pipeline;
pub mod syscalls;
pub mod wasm_to_clif;

pub use linker::PlatformLinker;
pub use pipeline::{
    ExecutableLinker, LinkConfigV1, LinkedBinaryV1, MachineCodeUnitV1, NativeArch, NativeOs,
    NativePlatform, OptConfigV1, StageVersionsV1, ISEL_REGALLOC_STAGE_VERSION, LINK_STAGE_VERSION,
    OPT_STAGE_VERSION,
};
pub use wasm_to_clif::{compile_wasm_to_machine_unit, parse_core_wasm, unsupported_imports};

use anyhow::{bail, Result};
use wasmparser::{Parser, Payload};

const SOLID_MAGIC: &[u8; 8] = b"SOLID01\0";

/// Extracts the primary guest core WebAssembly module from a `.solid` envelope,
/// a WASI Preview 2 component binary, or a raw core `.wasm` module.
pub fn extract_core_wasm(input: &[u8]) -> Result<Vec<u8>> {
    // 1. Unwrap `SOLID01\0` envelope if present (`magic(8) + meta_len(4) + meta_json + comp_len(8) + comp_bytes`)
    let wasm_or_comp = if input.len() >= 20 && &input[..8] == SOLID_MAGIC {
        let meta_len = u32::from_le_bytes(input[8..12].try_into()?) as usize;
        let comp_len_off = 12usize
            .checked_add(meta_len)
            .ok_or_else(|| anyhow::anyhow!("corrupt .solid envelope header offset overflow"))?;
        let comp_start = comp_len_off
            .checked_add(8)
            .ok_or_else(|| anyhow::anyhow!("corrupt .solid envelope header offset overflow"))?;
        if comp_start > input.len() {
            bail!("corrupt .solid envelope header");
        }
        let comp_len_u64 = u64::from_le_bytes(input[comp_len_off..comp_start].try_into()?);
        let comp_len = usize::try_from(comp_len_u64)
            .map_err(|_| anyhow::anyhow!("corrupt .solid envelope component length overflow"))?;
        let comp_end = comp_start
            .checked_add(comp_len)
            .ok_or_else(|| anyhow::anyhow!("corrupt .solid envelope component length overflow"))?;
        if comp_end > input.len() {
            bail!("corrupt .solid envelope component payload");
        }
        &input[comp_start..comp_end]
    } else {
        input
    };

    if wasm_or_comp.len() < 8 || &wasm_or_comp[0..4] != b"\0asm" {
        bail!("input is neither a .solid artifact nor a valid WebAssembly binary");
    }

    // Core Wasm module: version 0x01 0x00 0x00 0x00
    if &wasm_or_comp[4..8] == b"\x01\x00\x00\x00" {
        return Ok(wasm_or_comp.to_vec());
    }

    // Component Model binary: extract the primary guest core module (largest / exports run/_start)
    let mut best_core: Option<(usize, Vec<u8>)> = None;
    for payload in Parser::new(0).parse_all(wasm_or_comp) {
        if let Payload::ModuleSection { unchecked_range, .. } = payload? {
            let slice = &wasm_or_comp[unchecked_range.start..unchecked_range.end];
            let has_entry = parse_core_wasm(slice)
                .map(|p| {
                    p.exports.contains_key("wasi:cli/run@0.2.0#run")
                        || p.exports.contains_key("_start")
                        || p.exports.contains_key("main")
                        || p.exports.contains_key("run")
                })
                .unwrap_or(false);
            let score = slice.len() + if has_entry { 1_000_000_000 } else { 0 };
            if best_core.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best_core = Some((score, slice.to_vec()));
            }
        }
    }

    best_core
        .map(|(_, bytes)| bytes)
        .ok_or_else(|| anyhow::anyhow!("WebAssembly component contains no core guest module"))
}

/// Checks whether a `.solid` / `.wasm` binary can be assembled directly into a standalone
/// bare-metal native executable (returning `Ok(vec![])` if yes, or the list of unsupported
/// host imports if full WASI P2 host linking is required).
pub fn inspect_standalone_compatibility(input: &[u8]) -> Result<Vec<String>> {
    let core = extract_core_wasm(input)?;
    let parsed = parse_core_wasm(&core)?;
    Ok(unsupported_imports(&parsed))
}

/// Runs the complete 4-stage zero-LLVM native compiler & executable assembler pipeline:
/// `.solid` / `.wasm` → `solid-opt/v1` → `solid-isel-regalloc/v1` → `solid-link/v1` → native binary!
pub fn assemble_native_executable(
    input: &[u8],
    platform: NativePlatform,
    app_name: &str,
) -> Result<LinkedBinaryV1> {
    let core_wasm = extract_core_wasm(input)?;
    let parsed = parse_core_wasm(&core_wasm)?;
    let opt_cfg = OptConfigV1::default();
    let unit = compile_wasm_to_machine_unit(&parsed, platform, &opt_cfg)?;
    let linker = PlatformLinker;
    let link_cfg = LinkConfigV1 {
        stage_version: LINK_STAGE_VERSION.to_string(),
        app_name: app_name.to_string(),
        platform,
    };
    linker.link(&unit, &link_cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_real_solid_artifact_for_all_six_platforms() {
        let Ok(input_path) = std::env::var("SOLID_NATIVE_TEST_INPUT") else {
            return;
        };
        let bytes = std::fs::read(&input_path).expect("read test .solid");
        let out_dir = std::path::PathBuf::from(
            std::env::var("SOLID_NATIVE_TEST_OUT").unwrap_or_else(|_| "/tmp/solid-native-test".into()),
        );
        std::fs::create_dir_all(&out_dir).unwrap();
        for plat in [
            NativePlatform::DarwinArm64,
            NativePlatform::DarwinAmd64,
            NativePlatform::LinuxArm64,
            NativePlatform::LinuxAmd64,
            NativePlatform::WindowsAmd64,
            NativePlatform::WindowsArm64,
        ] {
            let linked = assemble_native_executable(&bytes, plat, "apl-demo")
                .unwrap_or_else(|e| panic!("assemble {} failed: {e:?}", plat.label()));
            let ext = if plat.os() == NativeOs::Windows { ".exe" } else { "" };
            let out_path = out_dir.join(format!("app-{}{}", plat.slug(), ext));
            std::fs::write(&out_path, &linked.bytes).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mut perms = std::fs::metadata(&out_path).unwrap().permissions();
                perms.set_mode(0o755);
                std::fs::set_permissions(&out_path, perms).unwrap();
            }
            eprintln!(
                "ASSEMBLED {}: {} bytes ({} text bytes, {} funcs, format={}, entry=0x{:x})",
                plat.label(),
                linked.total_bytes,
                linked.text_bytes,
                linked.functions_compiled,
                linked.format,
                linked.entry_vaddr
            );
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn host_platform() -> NativePlatform {
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            NativePlatform::DarwinArm64
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            NativePlatform::DarwinAmd64
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            NativePlatform::LinuxArm64
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            NativePlatform::LinuxAmd64
        }
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn run_wat_native(name: &str, wat_src: &str) -> std::process::Output {
        use std::os::unix::fs::PermissionsExt;
        let wasm = wat::parse_str(wat_src).expect("parse wat");
        let linked = assemble_native_executable(&wasm, host_platform(), name)
            .expect("assemble native executable");
        let dir = std::env::temp_dir().join(format!(
            "solid-native-asm-test-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let bin = dir.join(name);
        std::fs::write(&bin, &linked.bytes).unwrap();
        let mut perms = std::fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin, perms).unwrap();
        let out = std::process::Command::new(&bin)
            .output()
            .expect("execute assembled native binary");
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[test]
    fn solid_006_validator_rejects_invalid_wasm_and_oob_data_segment() {
        // Malformed bytecode (type mismatch on stack) rejected by wasmparser::Validator.
        let bad_wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
            0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type 0: () -> i32
            0x03, 0x02, 0x01, 0x00, // func 0: type 0
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // empty body returning nothing (invalid!)
        ];
        assert!(parse_core_wasm(&bad_wasm).is_err());

        // Active data segment overflowing initial linear memory rejected statically.
        let oob_data = wat::parse_str(
            r#"
            (module
              (memory 1 1)
              (data (i32.const 65534) "ABCD")
              (func (export "main") (result i32) i32.const 0))
            "#,
        )
        .unwrap();
        assert!(parse_core_wasm(&oob_data).is_err());
    }

    #[test]
    fn solid_016_rejects_comp_len_overflow_and_imported_globals_cleanly() {
        // 1. comp_len = u64::MAX in SOLID01 envelope must return clean Err without overflow/panic.
        let mut crafted = Vec::new();
        crafted.extend_from_slice(SOLID_MAGIC);
        crafted.extend_from_slice(&(2u32).to_le_bytes()); // meta_len = 2
        crafted.extend_from_slice(b"{}");
        crafted.extend_from_slice(&u64::MAX.to_le_bytes()); // comp_len = u64::MAX
        crafted.extend_from_slice(b"\0asm\x01\x00\x00\x00");
        assert!(extract_core_wasm(&crafted).is_err());

        // 2. Imported globals (non-function imports) must return clean Err without OOB panic.
        let imp_global_wat = wat::parse_str(
            r#"
            (module
              (import "env" "g" (global i32))
              (func (export "main") (result i32)
                global.get 0))
            "#,
        )
        .unwrap();
        assert!(parse_core_wasm(&imp_global_wat).is_err());
        assert!(assemble_native_executable(
            &imp_global_wat,
            NativePlatform::LinuxAmd64,
            "imp-global"
        )
        .is_err());
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[test]
    fn solid_006_bounds_checks_cfi_overlap_copy_srem_trunc_and_fd_allowlist() {
        // 1. OOB linear memory load traps deterministically (nonzero / signal).
        let oob_load = run_wat_native(
            "oob_load",
            r#"
            (module
              (memory 1 1)
              (func (export "main") (result i32)
                i32.const 65536
                i32.load))
            "#,
        );
        assert!(!oob_load.status.success(), "OOB load must trap");

        // 2. OOB call_indirect traps deterministically.
        let oob_ci = run_wat_native(
            "oob_ci",
            r#"
            (module
              (type $t (func (result i32)))
              (table 1 funcref)
              (elem (i32.const 0) $ok)
              (func $ok (type $t) i32.const 0)
              (func (export "main") (result i32)
                i32.const 1
                call_indirect (type $t)))
            "#,
        );
        assert!(!oob_ci.status.success(), "OOB call_indirect must trap");

        // 3. Wrong-signature call_indirect traps deterministically (CFI).
        let bad_sig_ci = run_wat_native(
            "bad_sig_ci",
            r#"
            (module
              (type $t_void (func (result i32)))
              (type $t_i32 (func (param i32) (result i32)))
              (table 2 funcref)
              (elem (i32.const 0) $f_i32)
              (func $f_i32 (type $t_i32) local.get 0)
              (func (export "main") (result i32)
                i32.const 0
                call_indirect (type $t_void)))
            "#,
        );
        assert!(!bad_sig_ci.status.success(), "wrong-signature call_indirect must trap");

        // 4. Null slot call_indirect traps deterministically.
        let null_ci = run_wat_native(
            "null_ci",
            r#"
            (module
              (type $t (func (result i32)))
              (table 2 funcref)
              (func (export "main") (result i32)
                i32.const 1
                call_indirect (type $t)))
            "#,
        );
        assert!(!null_ci.status.success(), "null call_indirect must trap");

        // 5. Trapping i32.trunc_f64_s(NaN) traps deterministically.
        let trunc_nan = run_wat_native(
            "trunc_nan",
            r#"
            (module
              (func (export "main") (result i32)
                f64.const nan
                i32.trunc_f64_s))
            "#,
        );
        assert!(!trunc_nan.status.success(), "i32.trunc_f64_s(NaN) must trap");

        // 6. Overlapping backward memory.copy + INT_MIN % -1 == 0 + valid call_indirect +
        //    fd_write allowlist (fd=99 returns EBADF=8, fd=1 succeeds) all conform to spec!
        let ok_spec = run_wat_native(
            "spec_ok",
            r#"
            (module
              (import "wasi_snapshot_preview1" "fd_write"
                (func $fd_write (param i32 i32 i32 i32) (result i32)))
              (type $t (func (param i32) (result i32)))
              (memory 1 1)
              (table 2 funcref)
              (elem (i32.const 0) $add1)
              (data (i32.const 0) "ABCDEFGH")
              (func $add1 (type $t)
                local.get 0
                i32.const 1
                i32.add)
              (func (export "main") (result i32)
                ;; A. Overlapping backward copy: [0..8) -> [2..10), expect "ABABCDEFGH"
                i32.const 2
                i32.const 0
                i32.const 8
                memory.copy
                ;; byte[2]=='A'(65), byte[5]=='D'(68), byte[9]=='H'(72)
                i32.const 2
                i32.load8_u
                i32.const 65
                i32.ne
                if (i32.const 11) return end
                i32.const 5
                i32.load8_u
                i32.const 68
                i32.ne
                if (i32.const 12) return end
                i32.const 9
                i32.load8_u
                i32.const 72
                i32.ne
                if (i32.const 13) return end

                ;; B. INT32_MIN % -1 == 0 and INT64_MIN % -1 == 0
                i32.const -2147483648
                i32.const -1
                i32.rem_s
                i32.const 0
                i32.ne
                if (i32.const 21) return end

                i64.const -9223372036854775808
                i64.const -1
                i64.rem_s
                i64.const 0
                i64.ne
                if (i32.const 22) return end

                ;; C. Valid matching-signature call_indirect(41) == 42
                i32.const 41
                i32.const 0
                call_indirect (type $t)
                i32.const 42
                i32.ne
                if (i32.const 31) return end

                ;; D. fd_write to disallowed fd=99 returns EBADF (8)
                i32.const 64
                i32.const 0
                i32.store
                i32.const 68
                i32.const 4
                i32.store
                i32.const 99
                i32.const 64
                i32.const 1
                i32.const 80
                call $fd_write
                i32.const 8
                i32.ne
                if (i32.const 41) return end

                i32.const 0))
            "#,
        );
        assert_eq!(
            ok_spec.status.code(),
            Some(0),
            "spec compliance binary should exit 0, got {:?}, stderr={}",
            ok_spec.status,
            String::from_utf8_lossy(&ok_spec.stderr)
        );
    }
}
