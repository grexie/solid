#[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
pub mod c_cpp;
#[cfg(feature = "lang-cs")]
pub mod csharp;
#[cfg(feature = "lang-go")]
pub mod go;
pub mod ir_builder;
#[cfg(feature = "lang-java")]
pub mod java;
pub mod lang_ast;
#[cfg(feature = "lang-python")]
pub mod python;
#[cfg(feature = "lang-ruby")]
pub mod ruby;
#[cfg(feature = "lang-rust")]
pub mod rust;
#[cfg(feature = "lang-swift")]
pub mod swift;
#[cfg(feature = "lang-typescript")]
pub mod typescript;
#[cfg(feature = "lang-vb")]
pub mod vb;

use crate::error::{CompilerError, CompilerResult};
use crate::frontend::{Language, LanguageFrontend};
use crate::ir::IrProgram;
#[cfg(feature = "lang-typescript")]
use std::path::PathBuf;

/// Returns the registered `LanguageFrontend` implementation for `language`.
pub fn get_frontend(language: Language) -> CompilerResult<Box<dyn LanguageFrontend>> {
    match language {
        #[cfg(feature = "lang-typescript")]
        Language::TypeScript => Ok(Box::new(typescript::TypeScriptFrontend)),
        #[cfg(feature = "lang-rust")]
        Language::Rust => Ok(Box::new(rust::RustFrontend)),
        #[cfg(feature = "lang-go")]
        Language::Go => Ok(Box::new(go::GoFrontend)),
        #[cfg(feature = "lang-c")]
        Language::C => Ok(Box::new(c_cpp::CFrontend)),
        #[cfg(feature = "lang-cpp")]
        Language::Cpp => Ok(Box::new(c_cpp::CppFrontend)),
        #[cfg(feature = "lang-swift")]
        Language::Swift => Ok(Box::new(swift::SwiftFrontend)),
        #[cfg(feature = "lang-java")]
        Language::Java => Ok(Box::new(java::JavaFrontend)),
        #[cfg(feature = "lang-python")]
        Language::Python => Ok(Box::new(python::PythonFrontend)),
        #[cfg(feature = "lang-cs")]
        Language::CSharp => Ok(Box::new(csharp::CSharpFrontend)),
        #[cfg(feature = "lang-vb")]
        Language::VisualBasic => Ok(Box::new(vb::VisualBasicFrontend)),
        #[cfg(feature = "lang-ruby")]
        Language::Ruby => Ok(Box::new(ruby::RubyFrontend)),
        #[allow(unreachable_patterns)]
        other => Err(CompilerError::Unsupported {
            loc: crate::error::SourceLoc::line_col(std::path::Path::new("<compiler>"), 1, 1),
            message: format!("language frontend '{}' is not compiled into this binary", other.display_name()),
        }),
    }
}

/// Compiles a single in-memory source snippet in `language` directly into canonical `IrProgram`.
/// Used by the metered playground backend and browser-runnable lazy-loaded Wasm compilers.
pub fn compile_source_snippet_to_ir(
    language: Language,
    source: &str,
    name: &str,
) -> CompilerResult<IrProgram> {
    match language {
        #[cfg(feature = "lang-typescript")]
        Language::TypeScript => {
            let graph = typescript::resolver::ProjectGraph {
                project_root: PathBuf::from("."),
                package_json: None,
                tsconfig: None,
                solid_manifest: None,
                entry_module: 0,
                modules: vec![typescript::resolver::LoadedModule {
                    id: 0,
                    path: PathBuf::from(format!("{name}.ts")),
                    source: source.to_string(),
                    is_dts: false,
                    imports: Default::default(),
                }],
                topo_order: vec![0],
                watched_files: vec![],
            };
            typescript::checker::check_and_lower(&graph)
        }
        #[cfg(feature = "lang-rust")]
        Language::Rust => rust::compile_rust_source(source, name),
        #[cfg(feature = "lang-go")]
        Language::Go => go::compile_go_source(source, name),
        #[cfg(feature = "lang-c")]
        Language::C => c_cpp::compile_c_source(source, name, false),
        #[cfg(feature = "lang-cpp")]
        Language::Cpp => c_cpp::compile_c_source(source, name, true),
        #[cfg(feature = "lang-swift")]
        Language::Swift => swift::compile_swift_source(source, name),
        #[cfg(feature = "lang-java")]
        Language::Java => java::compile_java_source(source, name),
        #[cfg(feature = "lang-python")]
        Language::Python => python::compile_python_source(source, name),
        #[cfg(feature = "lang-cs")]
        Language::CSharp => csharp::compile_csharp_source(source, name),
        #[cfg(feature = "lang-vb")]
        Language::VisualBasic => vb::compile_vb_source(source, name),
        #[cfg(feature = "lang-ruby")]
        Language::Ruby => ruby::compile_ruby_source(source, name),
        #[allow(unreachable_patterns)]
        other => Err(CompilerError::Unsupported {
            loc: crate::error::SourceLoc::line_col(std::path::Path::new("<compiler>"), 1, 1),
            message: format!("language frontend '{}' is not enabled in this compiler build", other.display_name()),
        }),
    }
}
