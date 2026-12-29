//! Solid unified multi-language compiler infrastructure.
//!
//! One shared frontend trait (`LanguageFrontend`), one canonical type system (`IrType`),
//! one canonical intermediate representation (`IrProgram`), one compact Wasm backend,
//! one WASI Preview 2 component builder, and 13 Solid-focused language frontends:
//! TypeScript, Rust, Go, C, C++, Swift, Java, Python, C#, Visual Basic, Ruby, Fortran, and Haskell.

pub mod codegen;
pub mod component;
pub mod error;
pub mod frontend;
pub mod frontends;
pub mod ir;
pub mod manifest;
#[cfg(feature = "lang-pages")]
pub mod pages;
#[cfg(feature = "native")]
pub mod pipeline;
pub mod runtime_stub;
pub mod types;

pub use codegen::compile_ir_to_wasm;
#[cfg(feature = "native")]
pub use component::encode_wasip2_component;
pub use error::{CompilerError, CompilerResult, SourceLoc};
pub use frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
pub use frontends::{compile_source_snippet_to_ir, get_frontend};
pub use ir::{IrProgram, WasiUsage};
#[cfg(feature = "native")]
pub use pipeline::{
    build_with_frontend, build_with_pipeline, compile_to_memory, link_ir_programs, BuildSummary,
    CompiledMemoryArtifact, PipelineOptions,
};
pub use runtime_stub::{language_runtime_stub_bytes, pages_runtime_stub_bytes, RUNTIME_STUB_VERSION};
#[cfg(feature = "lang-pages")]
pub use pages::{compile_pages_tree, render_gfm_html, CompiledPagesSite};
#[cfg(all(feature = "native", feature = "lang-pages"))]
pub use pages::{build_pages_bundle, PAGES_SERVER_WASM};
pub use types::IrType;

/// Compiles an in-memory source snippet in `language` directly into a validated WASI Preview 2
/// component byte slice (used by the metered playground backend).
#[cfg(feature = "native")]
pub fn compile_snippet_to_component(
    language: Language,
    source: &str,
    name: &str,
) -> CompilerResult<Vec<u8>> {
    let ir = compile_source_snippet_to_ir(language, source, name)?;
    let core_wasm = compile_ir_to_wasm(&ir)?;
    encode_wasip2_component(core_wasm, &ir.wasi_usage, &ir.exports)
}

/// Compiles an in-memory source snippet in `language` directly into a core Wasm module
/// (used by browser-runnable Wasm execution where JS provides lightweight WASI shims).
pub fn compile_snippet_to_core_wasm(
    language: Language,
    source: &str,
    name: &str,
) -> CompilerResult<Vec<u8>> {
    let ir = compile_source_snippet_to_ir(language, source, name)?;
    compile_ir_to_wasm(&ir)
}
