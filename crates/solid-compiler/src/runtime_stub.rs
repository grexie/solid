use crate::frontend::Language;
use wasm_encoder::{
    CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, Module,
    TypeSection, ValType,
};

pub const RUNTIME_STUB_VERSION: &str = "solid-rt/1";

/// Builds the canonical compact language runtime stub Wasm module for `language`.
///
/// Embedded into `.solid` files produced by `solid build --<lang>` and automatically
/// deduplicated by SHA-256 when `solid pkg` merges multiple `.solid` modules of the
/// same language into a single `.solid` bundle or standalone executable.
pub fn language_runtime_stub_bytes(language: Language) -> Vec<u8> {
    let mut module = Module::new();

    // Type 0: () -> i32 (runtime ABI tag)
    // Type 1: (f64) -> f64 (numeric canonical helper)
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    types.ty().function([ValType::F64], [ValType::F64]);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    funcs.function(1);
    module.section(&funcs);

    let mut exports = ExportSection::new();
    exports.export("solid_rt_lang_id", ExportKind::Func, 0);
    exports.export("solid_rt_norm_f64", ExportKind::Func, 1);
    module.section(&exports);

    let lang_id: i32 = match language {
        Language::TypeScript => 1,
        Language::Rust => 2,
        Language::Go => 3,
        Language::C => 4,
        Language::Cpp => 5,
        Language::Swift => 6,
        Language::Java => 7,
        Language::Python => 8,
        Language::CSharp => 9,
        Language::VisualBasic => 10,
        Language::Ruby => 11,
        Language::Fortran => 13,
        Language::Haskell => 14,
        Language::Apl => 15,
        Language::Cobol => 16,
        Language::Kotlin => 17,
        Language::Zig => 18,
        Language::Erlang => 19,
        Language::Lua => 20,
        Language::Pascal => 21,
        Language::Ada => 22,
        Language::Prolog => 23,
    };

    let mut code = CodeSection::new();
    let mut f0 = Function::new([]);
    f0.instruction(&Instruction::I32Const(lang_id));
    f0.instruction(&Instruction::End);
    code.function(&f0);

    let mut f1 = Function::new([]);
    f1.instruction(&Instruction::LocalGet(0));
    f1.instruction(&Instruction::F64Const(0.0.into()));
    f1.instruction(&Instruction::F64Add);
    f1.instruction(&Instruction::End);
    code.function(&f1);
    module.section(&code);

    // Custom metadata section naming the language runtime stub deterministically
    let meta = format!(
        "solid-language-runtime:{}:{}",
        language.display_name(),
        RUNTIME_STUB_VERSION
    );
    module.section(&wasm_encoder::CustomSection {
        name: "solid.runtime".into(),
        data: std::borrow::Cow::Borrowed(meta.as_bytes()),
    });

    module.finish()
}

/// Compact deterministic runtime stub for Grexie Pages (`solid build --pages`) `.solid` bundles.
pub fn pages_runtime_stub_bytes() -> Vec<u8> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    types.ty().function([], [ValType::I32]);
    module.section(&types);

    let mut funcs = FunctionSection::new();
    funcs.function(0);
    module.section(&funcs);

    let mut exports = ExportSection::new();
    exports.export("solid_rt_lang_id", ExportKind::Func, 0);
    module.section(&exports);

    let mut code = CodeSection::new();
    let mut f0 = Function::new([]);
    f0.instruction(&Instruction::I32Const(12));
    f0.instruction(&Instruction::End);
    code.function(&f0);
    module.section(&code);

    let meta = format!("solid-language-runtime:pages:{RUNTIME_STUB_VERSION}");
    module.section(&wasm_encoder::CustomSection {
        name: "solid.runtime".into(),
        data: std::borrow::Cow::Borrowed(meta.as_bytes()),
    });
    module.finish()
}
