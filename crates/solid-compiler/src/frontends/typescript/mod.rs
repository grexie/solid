pub mod any_check;
pub mod checker;
pub mod resolver;

use crate::error::CompilerResult;
use crate::frontend::{BuildRequest, FrontendResult, Language, LanguageFrontend};
use resolver::ProjectGraph;

pub struct TypeScriptFrontend;

impl LanguageFrontend for TypeScriptFrontend {
    fn language(&self) -> Language {
        Language::TypeScript
    }

    fn compile(&self, req: &BuildRequest<'_>) -> CompilerResult<FrontendResult> {
        let graph = ProjectGraph::load(req.input, req.name_override)?;
        let artifact_name = graph.artifact_name(req.name_override);
        let ir = checker::check_and_lower(&graph)?;
        Ok(FrontendResult {
            artifact_name,
            project_root: graph.project_root,
            manifest: graph.solid_manifest,
            ir,
            watched_files: graph.watched_files,
        })
    }
}
