use std::path::{Path, PathBuf};
use thiserror::Error;

/// Source location for compiler diagnostics across all language frontends.
#[derive(Debug, Clone)]
pub struct SourceLoc {
    pub file: PathBuf,
    pub line: usize,
    pub col: usize,
}

impl SourceLoc {
    pub fn from_offset(file: &Path, source: &str, offset: u32) -> Self {
        let off = (offset as usize).min(source.len());
        let prefix = &source[..off];
        let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
        let col = match prefix.rfind('\n') {
            Some(pos) => off - pos,
            None => off + 1,
        };
        Self {
            file: file.to_path_buf(),
            line,
            col,
        }
    }

    pub fn line_col(file: &Path, line: usize, col: usize) -> Self {
        Self {
            file: file.to_path_buf(),
            line,
            col,
        }
    }
}

impl std::fmt::Display for SourceLoc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.file.display(), self.line, self.col)
    }
}

#[derive(Debug, Error)]
pub enum CompilerError {
    #[error("{loc}: type 'any' is explicitly not supported by Solid ({detail})")]
    AnyNotSupported { loc: SourceLoc, detail: String },

    #[error("{loc}: parse error: {message}")]
    Parse { loc: SourceLoc, message: String },

    #[error("{loc}: type error: {message}")]
    Type { loc: SourceLoc, message: String },

    #[error("{loc}: unsupported language feature: {message}")]
    Unsupported { loc: SourceLoc, message: String },

    #[error("module resolution failed for '{specifier}' from {}: {reason}", from.display())]
    Resolve {
        specifier: String,
        from: PathBuf,
        reason: String,
    },

    #[error("manifest error: {0}")]
    Manifest(String),

    #[error("toolchain error ({language}): {message}")]
    Toolchain {
        language: &'static str,
        message: String,
    },

    #[error("codegen error: {0}")]
    Codegen(String),

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type CompilerResult<T> = std::result::Result<T, CompilerError>;
