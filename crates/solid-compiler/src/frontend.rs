use crate::error::CompilerResult;
use crate::ir::IrProgram;
use crate::manifest::SolidManifest;
use std::path::{Path, PathBuf};

/// Supported source languages for `solid build --<lang>` and `solid run --<lang>`.
///
/// All 10 languages compile through Solid's shared pure-Rust compiler infrastructure,
/// canonical `IrType` system, canonical `IrProgram` IR, compact Wasm backend, and
/// WASI Preview 2 component builder — with zero LLVM or external runtime dependencies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    TypeScript,
    Rust,
    Go,
    C,
    Cpp,
    Swift,
    Java,
    Python,
    CSharp,
    VisualBasic,
    Ruby,
    Fortran,
    Haskell,
    Apl,
    Cobol,
    Kotlin,
    Zig,
    Erlang,
    Lua,
    Pascal,
    Ada,
    Prolog,
}

impl Language {
    pub fn display_name(self) -> &'static str {
        match self {
            Language::TypeScript => "typescript",
            Language::Rust => "rust",
            Language::Go => "go",
            Language::C => "c",
            Language::Cpp => "cpp",
            Language::Swift => "swift",
            Language::Java => "java",
            Language::Python => "python",
            Language::CSharp => "cs",
            Language::VisualBasic => "vb",
            Language::Ruby => "ruby",
            Language::Fortran => "fortran",
            Language::Haskell => "haskell",
            Language::Apl => "apl",
            Language::Cobol => "cobol",
            Language::Kotlin => "kotlin",
            Language::Zig => "zig",
            Language::Erlang => "erlang",
            Language::Lua => "lua",
            Language::Pascal => "pascal",
            Language::Ada => "ada",
            Language::Prolog => "prolog",
        }
    }

    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            Language::TypeScript => &["ts", "mts", "cts", "tsx", "d.ts"],
            Language::Rust => &["rs"],
            Language::Go => &["go"],
            Language::C => &["c", "h"],
            Language::Cpp => &["cpp", "cc", "cxx", "hpp", "hh", "hxx", "h"],
            Language::Swift => &["swift"],
            Language::Java => &["java"],
            Language::Python => &["py"],
            Language::CSharp => &["cs"],
            Language::VisualBasic => &["vb"],
            Language::Ruby => &["rb"],
            Language::Fortran => &["f90", "f95", "f03", "f08", "f", "for"],
            Language::Haskell => &["hs"],
            Language::Apl => &["apl", "aplf", "apln", "dyalog"],
            Language::Cobol => &["cob", "cbl", "cpy"],
            Language::Kotlin => &["kt", "kts"],
            Language::Zig => &["zig"],
            Language::Erlang => &["erl", "escript"],
            Language::Lua => &["lua"],
            Language::Pascal => &["pas", "pp", "dpr"],
            Language::Ada => &["adb", "ads", "ada"],
            Language::Prolog => &["pl", "pro", "prolog"],
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext.to_ascii_lowercase().as_str() {
            "ts" | "mts" | "cts" | "tsx" => Some(Language::TypeScript),
            "rs" => Some(Language::Rust),
            "go" => Some(Language::Go),
            "c" => Some(Language::C),
            "cpp" | "cc" | "cxx" => Some(Language::Cpp),
            "swift" => Some(Language::Swift),
            "java" => Some(Language::Java),
            "py" => Some(Language::Python),
            "cs" => Some(Language::CSharp),
            "vb" => Some(Language::VisualBasic),
            "rb" => Some(Language::Ruby),
            "f90" | "f95" | "f03" | "f08" | "f" | "for" => Some(Language::Fortran),
            "hs" => Some(Language::Haskell),
            "apl" | "aplf" | "apln" | "dyalog" => Some(Language::Apl),
            "cob" | "cbl" | "cpy" => Some(Language::Cobol),
            "kt" | "kts" => Some(Language::Kotlin),
            "zig" => Some(Language::Zig),
            "erl" | "escript" => Some(Language::Erlang),
            "lua" => Some(Language::Lua),
            "pas" | "pp" | "dpr" => Some(Language::Pascal),
            "adb" | "ads" | "ada" => Some(Language::Ada),
            "pl" | "pro" | "prolog" => Some(Language::Prolog),
            _ => None,
        }
    }

    pub fn parse_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "typescript" | "ts" => Some(Language::TypeScript),
            "rust" | "rs" => Some(Language::Rust),
            "go" | "golang" => Some(Language::Go),
            "c" => Some(Language::C),
            "cpp" | "c++" | "cxx" => Some(Language::Cpp),
            "swift" => Some(Language::Swift),
            "java" => Some(Language::Java),
            "python" | "py" => Some(Language::Python),
            "cs" | "csharp" | "c#" => Some(Language::CSharp),
            "vb" | "visualbasic" | "visual-basic" | "vb.net" => Some(Language::VisualBasic),
            "ruby" | "rb" => Some(Language::Ruby),
            "fortran" | "f90" | "f95" | "f03" | "f08" => Some(Language::Fortran),
            "haskell" | "hs" => Some(Language::Haskell),
            "apl" | "dyalog" => Some(Language::Apl),
            "cobol" | "cob" | "cbl" => Some(Language::Cobol),
            "kotlin" | "kt" => Some(Language::Kotlin),
            "zig" => Some(Language::Zig),
            "erlang" | "erl" => Some(Language::Erlang),
            "lua" => Some(Language::Lua),
            "pascal" | "pas" | "fpc" => Some(Language::Pascal),
            "ada" | "adb" | "gnat" => Some(Language::Ada),
            "prolog" | "pl" | "pro" => Some(Language::Prolog),
            _ => None,
        }
    }
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.display_name())
    }
}

/// Input to any `LanguageFrontend::compile` invocation.
#[derive(Debug, Clone)]
pub struct BuildRequest<'a> {
    pub input: &'a Path,
    pub name_override: Option<&'a str>,
}

/// Complete result returned by any `LanguageFrontend` lowering into the canonical Solid IR.
#[derive(Debug)]
pub struct FrontendResult {
    /// Artifact/application name (resolved from CLI override, native manifest, or directory/file name).
    pub artifact_name: String,
    /// Project root directory used for resolving relative `embed.mounts` / `embed.modules`.
    pub project_root: PathBuf,
    /// Optional `SolidManifest` extracted from native project config (`package.json`, `Cargo.toml`,
    /// `pyproject.toml`, etc.) or sibling `solid.toml`.
    pub manifest: Option<SolidManifest>,
    /// Canonical Solid IR program ready for shared optimization, cross-language linking,
    /// compact Wasm codegen, and WASI Preview 2 component encoding.
    pub ir: IrProgram,
    /// All source, manifest, and config files participating in this build (used by `solid run` watcher).
    pub watched_files: Vec<PathBuf>,
}

/// Unified compiler frontend interface implemented by all 10 Solid languages.
///
/// Every frontend preserves its language's idioms, syntax, module tree, and type semantics
/// while targeting the single shared `IrType` / `IrProgram` canonical intermediate representation.
pub trait LanguageFrontend: Send + Sync {
    fn language(&self) -> Language;
    fn compile(&self, req: &BuildRequest<'_>) -> CompilerResult<FrontendResult>;
}
