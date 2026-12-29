//! Versioned compiler pipeline stage interfaces (`solid-opt/v1`, `solid-isel-regalloc/v1`,
//! `solid-link/v1`).
//!
//! Each stage communicates through an explicit, versioned, serializable contract so new
//! optimization passes, target architectures, register allocators, and executable format linkers
//! can evolve independently — while the Solid core runtime remains independently able to host
//! and execute these compiler/assembler `.solid-plugin`s without a bootstrap cycle.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

pub const OPT_STAGE_VERSION: &str = "solid-opt/v1";
pub const ISEL_REGALLOC_STAGE_VERSION: &str = "solid-isel-regalloc/v1";
pub const LINK_STAGE_VERSION: &str = "solid-link/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeArch {
    Aarch64,
    X86_64,
}

impl NativeArch {
    pub fn name(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::X86_64 => "x86_64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativeOs {
    Linux,
    Darwin,
    Windows,
}

impl NativeOs {
    pub fn name(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Darwin => "darwin",
            Self::Windows => "windows",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NativePlatform {
    DarwinArm64,
    DarwinAmd64,
    LinuxArm64,
    LinuxAmd64,
    WindowsAmd64,
    WindowsArm64,
}

impl NativePlatform {
    pub fn parse(raw: &str) -> Result<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('_', "-");
        match norm.as_str() {
            "darwin/arm64" | "darwin-arm64" | "macos/arm64" | "macos-arm64"
            | "aarch64-apple-darwin" => Ok(Self::DarwinArm64),
            "darwin/amd64" | "darwin-amd64" | "darwin/x86-64" | "darwin/x86_64"
            | "macos/amd64" | "macos-amd64" | "x86-64-apple-darwin" | "x86_64-apple-darwin" => {
                Ok(Self::DarwinAmd64)
            }
            "linux/arm64" | "linux-arm64" | "linux/aarch64" | "aarch64-unknown-linux-gnu" => {
                Ok(Self::LinuxArm64)
            }
            "linux/amd64" | "linux-amd64" | "linux/x86-64" | "linux/x86_64"
            | "x86-64-unknown-linux-gnu" | "x86_64-unknown-linux-gnu" => Ok(Self::LinuxAmd64),
            "windows/amd64" | "windows-amd64" | "win64" | "x86-64-pc-windows-msvc" => {
                Ok(Self::WindowsAmd64)
            }
            "windows/arm64" | "windows-arm64" | "aarch64-pc-windows-msvc" => Ok(Self::WindowsArm64),
            _ => bail!("unsupported native target platform '{raw}'"),
        }
    }

    pub fn arch(self) -> NativeArch {
        match self {
            Self::DarwinArm64 | Self::LinuxArm64 | Self::WindowsArm64 => NativeArch::Aarch64,
            Self::DarwinAmd64 | Self::LinuxAmd64 | Self::WindowsAmd64 => NativeArch::X86_64,
        }
    }

    pub fn os(self) -> NativeOs {
        match self {
            Self::DarwinArm64 | Self::DarwinAmd64 => NativeOs::Darwin,
            Self::LinuxArm64 | Self::LinuxAmd64 => NativeOs::Linux,
            Self::WindowsAmd64 | Self::WindowsArm64 => NativeOs::Windows,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin/arm64",
            Self::DarwinAmd64 => "darwin/amd64",
            Self::LinuxArm64 => "linux/arm64",
            Self::LinuxAmd64 => "linux/amd64",
            Self::WindowsAmd64 => "windows/amd64",
            Self::WindowsArm64 => "windows/arm64",
        }
    }

    pub fn slug(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "darwin-arm64",
            Self::DarwinAmd64 => "darwin-amd64",
            Self::LinuxArm64 => "linux-arm64",
            Self::LinuxAmd64 => "linux-amd64",
            Self::WindowsAmd64 => "windows-amd64",
            Self::WindowsArm64 => "windows-arm64",
        }
    }

    pub fn format_name(self) -> &'static str {
        match self.os() {
            NativeOs::Linux => "elf64",
            NativeOs::Darwin => "macho64",
            NativeOs::Windows => "pe32+",
        }
    }

    pub fn cranelift_triple(self) -> &'static str {
        match self {
            Self::DarwinArm64 => "aarch64-apple-darwin",
            Self::DarwinAmd64 => "x86_64-apple-darwin",
            Self::LinuxArm64 => "aarch64-unknown-linux-gnu",
            Self::LinuxAmd64 => "x86_64-unknown-linux-gnu",
            Self::WindowsAmd64 => "x86_64-pc-windows-msvc",
            Self::WindowsArm64 => "aarch64-pc-windows-msvc",
        }
    }
}

// ============================================================================
// Stage 2: Optimization Interface (`solid-opt/v1`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptConfigV1 {
    pub stage_version: String,
    pub opt_level: String, // "speed", "speed_and_size", "none"
    pub enable_egraph: bool,
    pub enable_alias_analysis: bool,
}

impl Default for OptConfigV1 {
    fn default() -> Self {
        Self {
            stage_version: OPT_STAGE_VERSION.to_string(),
            opt_level: "speed".to_string(),
            enable_egraph: true,
            enable_alias_analysis: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptReportV1 {
    pub stage_version: String,
    pub opt_level: String,
    pub functions_optimized: usize,
    pub passes: Vec<String>,
}

// ============================================================================
// Stage 3: Instruction Selection & Register Allocation (`solid-isel-regalloc/v1`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MachineRelocKindV1 {
    /// ARM64 26-bit PC-relative branch (`bl <sym>`)
    Aarch64Call26,
    /// x86-64 32-bit PC-relative call/jmp (`call rel32`)
    X86CallPCRel4,
    /// x86-64 32-bit PC-relative address reference
    X86PCRel4,
    /// 64-bit absolute address
    Abs8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelocSymbolV1 {
    /// Defined Wasm function index (within unified function index space)
    Func(u32),
    /// Native OS write intrinsic: `(fd: i64, ptr: i64, len: i64) -> i64`
    OsWrite,
    /// Native OS exit intrinsic: `(code: i64) -> !`
    OsExit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineRelocV1 {
    pub offset: u32,
    pub kind: MachineRelocKindV1,
    pub target: RelocSymbolV1,
    pub addend: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledFuncV1 {
    pub func_index: u32,
    pub name: String,
    pub code: Vec<u8>,
    pub relocs: Vec<MachineRelocV1>,
    pub align: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSegmentV1 {
    pub mem_offset: u32,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineCodeUnitV1 {
    pub stage_version: String,
    pub arch: NativeArch,
    pub os: NativeOs,
    pub opt_report: OptReportV1,
    pub functions: Vec<CompiledFuncV1>,
    /// Index of the Wasm entry function (`wasi:cli/run#run`, `_start`, or `main`)
    pub entry_func_index: u32,
    /// Whether entry function returns an i32 WASI result (`0 = Ok`, nonzero = Err)
    pub entry_returns_i32: bool,
    pub initial_mem_pages: u32,
    pub max_mem_pages: u32,
    pub globals_init: Vec<u64>,
    pub data_segments: Vec<DataSegmentV1>,
    /// Table element entries: `(slot_index, wasm_func_index)`
    pub table_elements: Vec<(u32, u32)>,
    /// Canonical non-zero signature ID parallel to `table_elements` for `call_indirect` CFI (`SOLID-006`).
    #[serde(default)]
    pub table_element_sigs: Vec<u64>,
    pub table_size: u32,
}

// ============================================================================
// Stage 4: Executable Linking & Format Emission (`solid-link/v1`)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkConfigV1 {
    pub stage_version: String,
    pub app_name: String,
    pub platform: NativePlatform,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LinkedBinaryV1 {
    pub stage_version: String,
    pub platform: String,
    pub arch: String,
    pub format: String,
    pub optimizer: String,
    pub stage_versions: StageVersionsV1,
    pub entry_vaddr: u64,
    pub text_bytes: usize,
    pub total_bytes: usize,
    pub functions_compiled: usize,
    pub sha256: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageVersionsV1 {
    pub opt: String,
    pub isel_regalloc: String,
    pub link: String,
}

impl Default for StageVersionsV1 {
    fn default() -> Self {
        Self {
            opt: OPT_STAGE_VERSION.to_string(),
            isel_regalloc: ISEL_REGALLOC_STAGE_VERSION.to_string(),
            link: LINK_STAGE_VERSION.to_string(),
        }
    }
}

/// Trait for pluggable Stage 4 executable linkers (ELF64, Mach-O 64-bit, PE32+, future formats).
pub trait ExecutableLinker {
    fn stage_version(&self) -> &'static str {
        LINK_STAGE_VERSION
    }
    fn link(&self, unit: &MachineCodeUnitV1, cfg: &LinkConfigV1) -> Result<LinkedBinaryV1>;
}
