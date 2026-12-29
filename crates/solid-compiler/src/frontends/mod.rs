#[cfg(feature = "lang-ada")]
pub mod ada;
#[cfg(feature = "lang-apl")]
pub mod apl;
#[cfg(any(feature = "lang-c", feature = "lang-cpp"))]
pub mod c_cpp;
#[cfg(feature = "lang-cobol")]
pub mod cobol;
#[cfg(feature = "lang-cs")]
pub mod csharp;
#[cfg(feature = "lang-erlang")]
pub mod erlang;
#[cfg(feature = "lang-fortran")]
pub mod fortran;
#[cfg(feature = "lang-go")]
pub mod go;
#[cfg(feature = "lang-haskell")]
pub mod haskell;
pub mod ir_builder;
#[cfg(feature = "lang-java")]
pub mod java;
#[cfg(feature = "lang-kotlin")]
pub mod kotlin;
pub mod lang_ast;
#[cfg(feature = "lang-lua")]
pub mod lua;
#[cfg(feature = "lang-pascal")]
pub mod pascal;
#[cfg(feature = "lang-prolog")]
pub mod prolog;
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
#[cfg(feature = "lang-zig")]
pub mod zig;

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
        #[cfg(feature = "lang-fortran")]
        Language::Fortran => Ok(Box::new(fortran::FortranFrontend)),
        #[cfg(feature = "lang-haskell")]
        Language::Haskell => Ok(Box::new(haskell::HaskellFrontend)),
        #[cfg(feature = "lang-apl")]
        Language::Apl => Ok(Box::new(apl::AplFrontend)),
        #[cfg(feature = "lang-cobol")]
        Language::Cobol => Ok(Box::new(cobol::CobolFrontend)),
        #[cfg(feature = "lang-kotlin")]
        Language::Kotlin => Ok(Box::new(kotlin::KotlinFrontend)),
        #[cfg(feature = "lang-zig")]
        Language::Zig => Ok(Box::new(zig::ZigFrontend)),
        #[cfg(feature = "lang-erlang")]
        Language::Erlang => Ok(Box::new(erlang::ErlangFrontend)),
        #[cfg(feature = "lang-lua")]
        Language::Lua => Ok(Box::new(lua::LuaFrontend)),
        #[cfg(feature = "lang-pascal")]
        Language::Pascal => Ok(Box::new(pascal::PascalFrontend)),
        #[cfg(feature = "lang-ada")]
        Language::Ada => Ok(Box::new(ada::AdaFrontend)),
        #[cfg(feature = "lang-prolog")]
        Language::Prolog => Ok(Box::new(prolog::PrologFrontend)),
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
        #[cfg(feature = "lang-fortran")]
        Language::Fortran => fortran::compile_fortran_source(source, name),
        #[cfg(feature = "lang-haskell")]
        Language::Haskell => haskell::compile_haskell_source(source, name),
        #[cfg(feature = "lang-apl")]
        Language::Apl => apl::compile_apl_source(source, name),
        #[cfg(feature = "lang-cobol")]
        Language::Cobol => cobol::compile_cobol_source(source, name),
        #[cfg(feature = "lang-kotlin")]
        Language::Kotlin => kotlin::compile_kotlin_source(source, name),
        #[cfg(feature = "lang-zig")]
        Language::Zig => zig::compile_zig_source(source, name),
        #[cfg(feature = "lang-erlang")]
        Language::Erlang => erlang::compile_erlang_source(source, name),
        #[cfg(feature = "lang-lua")]
        Language::Lua => lua::compile_lua_source(source, name),
        #[cfg(feature = "lang-pascal")]
        Language::Pascal => pascal::compile_pascal_source(source, name),
        #[cfg(feature = "lang-ada")]
        Language::Ada => ada::compile_ada_source(source, name),
        #[cfg(feature = "lang-prolog")]
        Language::Prolog => prolog::compile_prolog_source(source, name),
        #[allow(unreachable_patterns)]
        other => Err(CompilerError::Unsupported {
            loc: crate::error::SourceLoc::line_col(std::path::Path::new("<compiler>"), 1, 1),
            message: format!("language frontend '{}' is not enabled in this compiler build", other.display_name()),
        }),
    }
}
