use crate::error::{CompilerError, CompilerResult, SourceLoc};
use crate::manifest::{
    load_sibling_solid_toml, manifest_from_json_value, strip_jsonc, SolidManifest,
};
use oxc_allocator::Allocator;
use oxc_ast::ast::Statement;
use oxc_parser::Parser;
use oxc_span::SourceType;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub type ModuleId = usize;

/// Parsed npm `package.json` subset relevant to TypeScript tree resolution and Solid manifests.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PackageJson {
    pub name: Option<String>,
    pub version: Option<String>,
    pub main: Option<String>,
    pub module: Option<String>,
    pub source: Option<String>,
    pub types: Option<String>,
    pub typings: Option<String>,
    #[serde(rename = "type")]
    pub pkg_type: Option<String>,
    pub exports: Option<serde_json::Value>,
    pub imports: Option<serde_json::Value>,
    /// Embedded Solid manifest (`solid.toml` schema represented as JSON object or TOML string).
    pub solid: Option<serde_json::Value>,
}

impl PackageJson {
    pub fn from_file(path: &Path) -> CompilerResult<Self> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            CompilerError::Manifest(format!("failed to read {}: {e}", path.display()))
        })?;
        serde_json::from_str(&raw).map_err(|e| {
            CompilerError::Manifest(format!("failed to parse {}: {e}", path.display()))
        })
    }
}

/// Subset of `tsconfig.json` compiler options relevant to module resolution.
#[derive(Debug, Clone, Default)]
pub struct TsConfig {
    pub base_url: Option<PathBuf>,
    pub root_dir: Option<PathBuf>,
    pub out_dir: Option<PathBuf>,
    pub paths: HashMap<String, Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RawTsConfig {
    extends: Option<String>,
    #[serde(rename = "compilerOptions")]
    compiler_options: Option<RawCompilerOptions>,
}

#[derive(Debug, Deserialize)]
struct RawCompilerOptions {
    #[serde(rename = "baseUrl")]
    base_url: Option<String>,
    #[serde(rename = "rootDir")]
    root_dir: Option<String>,
    #[serde(rename = "outDir")]
    out_dir: Option<String>,
    paths: Option<HashMap<String, Vec<String>>>,
}

impl TsConfig {
    pub fn load_if_present(dir: &Path) -> CompilerResult<Option<Self>> {
        let path = dir.join("tsconfig.json");
        if !path.is_file() {
            return Ok(None);
        }
        Self::from_file(&path, 0).map(Some)
    }

    fn from_file(path: &Path, depth: usize) -> CompilerResult<Self> {
        if depth > 8 {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path).map_err(|e| {
            CompilerError::Manifest(format!("failed to read {}: {e}", path.display()))
        })?;
        let cleaned = strip_jsonc(&raw);
        let parsed: RawTsConfig = serde_json::from_str(&cleaned).map_err(|e| {
            CompilerError::Manifest(format!("failed to parse {}: {e}", path.display()))
        })?;

        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut cfg = if let Some(ext) = parsed.extends {
            let ext_path = if ext.ends_with(".json") {
                dir.join(&ext)
            } else {
                dir.join(format!("{ext}.json"))
            };
            if ext_path.is_file() {
                Self::from_file(&ext_path, depth + 1)?
            } else {
                Self::default()
            }
        } else {
            Self::default()
        };

        if let Some(opts) = parsed.compiler_options {
            if let Some(b) = opts.base_url {
                cfg.base_url = Some(dir.join(b));
            }
            if let Some(r) = opts.root_dir {
                cfg.root_dir = Some(dir.join(r));
            }
            if let Some(o) = opts.out_dir {
                cfg.out_dir = Some(dir.join(o));
            }
            if let Some(p) = opts.paths {
                for (k, v) in p {
                    cfg.paths.insert(k, v);
                }
            }
        }
        Ok(cfg)
    }
}

#[derive(Debug, Clone)]
pub struct LoadedModule {
    pub id: ModuleId,
    pub path: PathBuf,
    pub source: String,
    pub is_dts: bool,
    pub imports: HashMap<String, ModuleId>,
}

#[derive(Debug)]
pub struct ProjectGraph {
    pub project_root: PathBuf,
    pub package_json: Option<PackageJson>,
    pub tsconfig: Option<TsConfig>,
    pub solid_manifest: Option<SolidManifest>,
    pub entry_module: ModuleId,
    pub modules: Vec<LoadedModule>,
    pub topo_order: Vec<ModuleId>,
    pub watched_files: Vec<PathBuf>,
}

const TS_EXTENSIONS: &[&str] = &["ts", "mts", "cts", "tsx", "d.ts", "d.mts", "d.cts"];
const EXPORT_CONDITIONS: &[&str] = &[
    "solid",
    "typescript",
    "source",
    "import",
    "module",
    "default",
    "require",
    "node",
    "types",
];

impl ProjectGraph {
    pub fn load(input: &Path, name_override: Option<&str>) -> CompilerResult<Self> {
        let abs_input = canonicalize_soft(input)?;
        let mut watched_files = Vec::new();

        let (project_root, pkg_json, tsconfig, entry_path) = if abs_input.is_dir() {
            let pkg_path = abs_input.join("package.json");
            let pkg = if pkg_path.is_file() {
                watched_files.push(pkg_path.clone());
                Some(PackageJson::from_file(&pkg_path)?)
            } else {
                None
            };
            let tc_path = abs_input.join("tsconfig.json");
            if tc_path.is_file() {
                watched_files.push(tc_path);
            }
            let tsconfig = TsConfig::load_if_present(&abs_input)?;
            let entry = resolve_package_entry(&abs_input, pkg.as_ref(), tsconfig.as_ref())?;
            (abs_input, pkg, tsconfig, entry)
        } else if abs_input.file_name().and_then(|s| s.to_str()) == Some("package.json") {
            let root = abs_input
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            watched_files.push(abs_input.clone());
            let pkg = PackageJson::from_file(&abs_input)?;
            let tc_path = root.join("tsconfig.json");
            if tc_path.is_file() {
                watched_files.push(tc_path);
            }
            let tsconfig = TsConfig::load_if_present(&root)?;
            let entry = resolve_package_entry(&root, Some(&pkg), tsconfig.as_ref())?;
            (root, Some(pkg), tsconfig, entry)
        } else if abs_input.is_file() {
            let parent = abs_input
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            let (root, pkg) = find_nearest_package_json(&parent)?;
            let pkg_path = root.join("package.json");
            if pkg_path.is_file() {
                watched_files.push(pkg_path);
            }
            let tc_path = root.join("tsconfig.json");
            if tc_path.is_file() {
                watched_files.push(tc_path);
            }
            let tsconfig = TsConfig::load_if_present(&root)?;
            (root, pkg, tsconfig, abs_input)
        } else {
            return Err(CompilerError::Resolve {
                specifier: input.display().to_string(),
                from: std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
                reason: "input path does not exist".to_string(),
            });
        };

        let fallback_name = name_override
            .map(|s| s.to_string())
            .or_else(|| pkg_json.as_ref().and_then(|p| p.name.clone()))
            .or_else(|| {
                project_root
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "app".to_string());

        let solid_manifest = if let Some(val) = pkg_json.as_ref().and_then(|p| p.solid.as_ref()) {
            manifest_from_json_value(val, &fallback_name)?
        } else {
            let sib = project_root.join("solid.toml");
            if sib.is_file() {
                watched_files.push(sib);
            }
            load_sibling_solid_toml(&project_root, &fallback_name)?
        };

        let mut loader = GraphLoader {
            project_root: project_root.clone(),
            tsconfig: tsconfig.clone(),
            path_to_id: HashMap::new(),
            modules: Vec::new(),
            visited: HashSet::new(),
            topo_order: Vec::new(),
        };

        let entry_module = loader.load_module(&entry_path)?;
        for m in &loader.modules {
            watched_files.push(m.path.clone());
        }

        Ok(Self {
            project_root,
            package_json: pkg_json,
            tsconfig,
            solid_manifest,
            entry_module,
            modules: loader.modules,
            topo_order: loader.topo_order,
            watched_files,
        })
    }

    pub fn artifact_name(&self, name_override: Option<&str>) -> String {
        if let Some(n) = name_override {
            return n.to_string();
        }
        if let Some(m) = &self.solid_manifest {
            return m.app.name.clone();
        }
        if let Some(pkg) = &self.package_json {
            if let Some(n) = &pkg.name {
                return n.clone();
            }
        }
        self.project_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string()
    }
}

struct GraphLoader {
    project_root: PathBuf,
    tsconfig: Option<TsConfig>,
    path_to_id: HashMap<PathBuf, ModuleId>,
    modules: Vec<LoadedModule>,
    visited: HashSet<ModuleId>,
    topo_order: Vec<ModuleId>,
}

impl GraphLoader {
    fn load_module(&mut self, raw_path: &Path) -> CompilerResult<ModuleId> {
        let canon = canonicalize_soft(raw_path)?;
        if let Some(&id) = self.path_to_id.get(&canon) {
            return Ok(id);
        }

        let source = std::fs::read_to_string(&canon).map_err(|e| CompilerError::Resolve {
            specifier: canon.display().to_string(),
            from: self.project_root.clone(),
            reason: format!("failed to read source file: {e}"),
        })?;

        let is_dts = is_dts_path(&canon);
        let id = self.modules.len();
        self.path_to_id.insert(canon.clone(), id);
        self.modules.push(LoadedModule {
            id,
            path: canon.clone(),
            source: source.clone(),
            is_dts,
            imports: HashMap::new(),
        });

        let specifiers = extract_specifiers(&canon, &source)?;
        let mut resolved_imports = HashMap::new();
        for spec in specifiers {
            let target_path =
                resolve_specifier(&spec, &canon, &self.project_root, self.tsconfig.as_ref())?;
            let dep_id = self.load_module(&target_path)?;
            resolved_imports.insert(spec, dep_id);
        }
        self.modules[id].imports = resolved_imports;

        if self.visited.insert(id) {
            self.topo_order.push(id);
        }

        Ok(id)
    }
}

pub fn source_type_for_path(path: &Path) -> SourceType {
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("index.ts");
    if fname.ends_with(".d.ts") || fname.ends_with(".d.mts") || fname.ends_with(".d.cts") {
        SourceType::d_ts()
    } else if fname.ends_with(".tsx") {
        SourceType::tsx()
    } else {
        SourceType::ts()
    }
}

fn is_dts_path(path: &Path) -> bool {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    fname.ends_with(".d.ts") || fname.ends_with(".d.mts") || fname.ends_with(".d.cts")
}

fn extract_specifiers(path: &Path, source: &str) -> CompilerResult<Vec<String>> {
    let allocator = Allocator::default();
    let source_type = source_type_for_path(path);
    let ret = Parser::new(&allocator, source, source_type).parse();
    if let Some(err) = ret.diagnostics.first() {
        let offset = err
            .labels
            .first()
            .map(|l| l.offset() as u32)
            .unwrap_or(0);
        return Err(CompilerError::Parse {
            loc: SourceLoc::from_offset(path, source, offset),
            message: err.to_string(),
        });
    }

    let mut specs = Vec::new();
    let mut seen = HashSet::new();
    let mut push_spec = |s: &str| {
        if seen.insert(s.to_string()) {
            specs.push(s.to_string());
        }
    };

    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("///") {
            if let Some(idx) = rest.find("path=") {
                let after = &rest[idx + 5..];
                let quote = after.chars().next();
                if quote == Some('"') || quote == Some('\'') {
                    let q = quote.unwrap();
                    if let Some(end) = after[1..].find(q) {
                        push_spec(&after[1..1 + end]);
                    }
                }
            }
        }
    }

    for stmt in &ret.program.body {
        match stmt {
            Statement::ImportDeclaration(decl) => {
                if let Some(s) = decl.source.value.as_str() {
                    push_spec(s);
                }
            }
            Statement::ExportFromDeclaration(decl) => {
                if let Some(s) = decl.source.value.as_str() {
                    push_spec(s);
                }
            }
            Statement::ExportAllDeclaration(decl) => {
                if let Some(s) = decl.source.value.as_str() {
                    push_spec(s);
                }
            }
            _ => {}
        }
    }

    Ok(specs)
}

fn find_nearest_package_json(start_dir: &Path) -> CompilerResult<(PathBuf, Option<PackageJson>)> {
    let mut cur = Some(start_dir);
    while let Some(dir) = cur {
        let candidate = dir.join("package.json");
        if candidate.is_file() {
            return Ok((dir.to_path_buf(), Some(PackageJson::from_file(&candidate)?)));
        }
        cur = dir.parent();
    }
    Ok((start_dir.to_path_buf(), None))
}

fn resolve_package_entry(
    pkg_dir: &Path,
    pkg: Option<&PackageJson>,
    tsconfig: Option<&TsConfig>,
) -> CompilerResult<PathBuf> {
    if let Some(pkg) = pkg {
        if let Some(exports) = &pkg.exports {
            if let Some(target) = resolve_exports_subpath(exports, ".") {
                if let Some(found) = resolve_ts_candidate(pkg_dir, &target, tsconfig) {
                    return Ok(found);
                }
            }
        }
        if let Some(source) = &pkg.source {
            if let Some(found) = resolve_ts_candidate(pkg_dir, source, tsconfig) {
                return Ok(found);
            }
        }
        if let Some(module) = &pkg.module {
            if let Some(found) = resolve_ts_candidate(pkg_dir, module, tsconfig) {
                return Ok(found);
            }
        }
        if let Some(main) = &pkg.main {
            if let Some(found) = resolve_ts_candidate(pkg_dir, main, tsconfig) {
                return Ok(found);
            }
        }
    }

    for candidate in &[
        "src/index.ts",
        "index.ts",
        "src/main.ts",
        "main.ts",
        "src/index.mts",
        "index.mts",
    ] {
        let p = pkg_dir.join(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }

    if let Some(pkg) = pkg {
        if let Some(types) = pkg.types.as_deref().or(pkg.typings.as_deref()) {
            if let Some(found) = resolve_ts_candidate(pkg_dir, types, tsconfig) {
                return Ok(found);
            }
        }
    }

    Err(CompilerError::Resolve {
        specifier: pkg_dir.display().to_string(),
        from: pkg_dir.to_path_buf(),
        reason: "could not locate TypeScript entry point (checked exports, source, module, main, src/index.ts, index.ts)".to_string(),
    })
}

fn resolve_specifier(
    specifier: &str,
    from_file: &Path,
    project_root: &Path,
    tsconfig: Option<&TsConfig>,
) -> CompilerResult<PathBuf> {
    let from_dir = from_file.parent().unwrap_or(project_root);

    if specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier == "."
        || specifier == ".."
    {
        if let Some(found) = resolve_ts_candidate(from_dir, specifier, tsconfig) {
            return Ok(found);
        }
        return Err(CompilerError::Resolve {
            specifier: specifier.to_string(),
            from: from_file.to_path_buf(),
            reason: "relative module not found".to_string(),
        });
    }

    if specifier.starts_with('#') {
        if let Ok((pkg_dir, Some(pkg))) = find_nearest_package_json(from_dir) {
            if let Some(imports) = &pkg.imports {
                if let Some(target) = resolve_exports_subpath(imports, specifier) {
                    if let Some(found) = resolve_ts_candidate(&pkg_dir, &target, tsconfig) {
                        return Ok(found);
                    }
                }
            }
        }
    }

    if let Some(cfg) = tsconfig {
        let base = cfg.base_url.as_deref().unwrap_or(project_root);
        if let Some(found) = resolve_tsconfig_paths(specifier, base, &cfg.paths, tsconfig) {
            return Ok(found);
        }
        if let Some(base_url) = &cfg.base_url {
            if let Some(found) = resolve_ts_candidate(base_url, specifier, tsconfig) {
                return Ok(found);
            }
        }
    }

    let (pkg_name, subpath) = split_npm_specifier(specifier);
    let mut cur = Some(from_dir);
    while let Some(dir) = cur {
        let pkg_dir = dir.join("node_modules").join(&pkg_name);
        if pkg_dir.is_dir() {
            let pkg_json_path = pkg_dir.join("package.json");
            let pkg_json = if pkg_json_path.is_file() {
                Some(PackageJson::from_file(&pkg_json_path)?)
            } else {
                None
            };
            let pkg_tsconfig = TsConfig::load_if_present(&pkg_dir).ok().flatten();

            if let Some(sub) = &subpath {
                let export_key = format!("./{sub}");
                if let Some(exports) = pkg_json.as_ref().and_then(|p| p.exports.as_ref()) {
                    if let Some(target) = resolve_exports_subpath(exports, &export_key) {
                        if let Some(found) =
                            resolve_ts_candidate(&pkg_dir, &target, pkg_tsconfig.as_ref())
                        {
                            return Ok(found);
                        }
                    }
                }
                if let Some(found) = resolve_ts_candidate(&pkg_dir, sub, pkg_tsconfig.as_ref()) {
                    return Ok(found);
                }
            } else if let Ok(found) =
                resolve_package_entry(&pkg_dir, pkg_json.as_ref(), pkg_tsconfig.as_ref())
            {
                return Ok(found);
            }
        }
        cur = dir.parent();
    }

    Err(CompilerError::Resolve {
        specifier: specifier.to_string(),
        from: from_file.to_path_buf(),
        reason: "module not found in relative paths, tsconfig paths, or node_modules".to_string(),
    })
}

fn resolve_tsconfig_paths(
    specifier: &str,
    base: &Path,
    paths: &HashMap<String, Vec<String>>,
    tsconfig: Option<&TsConfig>,
) -> Option<PathBuf> {
    if let Some(targets) = paths.get(specifier) {
        for t in targets {
            if let Some(found) = resolve_ts_candidate(base, t, tsconfig) {
                return Some(found);
            }
        }
    }
    for (pattern, targets) in paths {
        if let Some(star) = pattern.find('*') {
            let prefix = &pattern[..star];
            let suffix = &pattern[star + 1..];
            if specifier.starts_with(prefix)
                && specifier.ends_with(suffix)
                && specifier.len() >= prefix.len() + suffix.len()
            {
                let matched = &specifier[prefix.len()..specifier.len() - suffix.len()];
                for t in targets {
                    let expanded = t.replacen('*', matched, 1);
                    if let Some(found) = resolve_ts_candidate(base, &expanded, tsconfig) {
                        return Some(found);
                    }
                }
            }
        }
    }
    None
}

fn split_npm_specifier(specifier: &str) -> (String, Option<String>) {
    if specifier.starts_with('@') {
        let mut parts = specifier.splitn(3, '/');
        let scope = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        let sub = parts.next().map(|s| s.to_string());
        (format!("{scope}/{name}"), sub)
    } else {
        let mut parts = specifier.splitn(2, '/');
        let name = parts.next().unwrap_or("").to_string();
        let sub = parts.next().map(|s| s.to_string());
        (name, sub)
    }
}

fn resolve_exports_subpath(exports: &serde_json::Value, subpath: &str) -> Option<String> {
    match exports {
        serde_json::Value::String(s) => {
            if subpath == "." {
                Some(s.clone())
            } else {
                None
            }
        }
        serde_json::Value::Object(map) => {
            if let Some(val) = map.get(subpath) {
                if let Some(resolved) = pick_export_condition(val) {
                    return Some(resolved);
                }
            }
            for (k, v) in map {
                if let Some(star) = k.find('*') {
                    let prefix = &k[..star];
                    let suffix = &k[star + 1..];
                    if subpath.starts_with(prefix)
                        && subpath.ends_with(suffix)
                        && subpath.len() >= prefix.len() + suffix.len()
                    {
                        let matched = &subpath[prefix.len()..subpath.len() - suffix.len()];
                        if let Some(template) = pick_export_condition(v) {
                            return Some(template.replacen('*', matched, 1));
                        }
                    }
                }
            }
            if subpath == "." && !map.keys().any(|k| k.starts_with('.')) {
                return pick_export_condition(exports);
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(r) = resolve_exports_subpath(item, subpath) {
                    return Some(r);
                }
            }
            None
        }
        _ => None,
    }
}

fn pick_export_condition(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => {
            for cond in EXPORT_CONDITIONS {
                if let Some(inner) = map.get(*cond) {
                    if let Some(s) = pick_export_condition(inner) {
                        return Some(s);
                    }
                }
            }
            for inner in map.values() {
                if let Some(s) = pick_export_condition(inner) {
                    return Some(s);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(s) = pick_export_condition(item) {
                    return Some(s);
                }
            }
            None
        }
        _ => None,
    }
}

fn resolve_ts_candidate(
    base_dir: &Path,
    rel: &str,
    tsconfig: Option<&TsConfig>,
) -> Option<PathBuf> {
    let raw = base_dir.join(rel);

    if let Some(ext) = raw.extension().and_then(|s| s.to_str()) {
        if matches!(ext, "js" | "mjs" | "cjs") {
            let mapped_exts: &[&str] = match ext {
                "mjs" => &["mts", "ts", "d.mts", "d.ts"],
                "cjs" => &["cts", "ts", "d.cts", "d.ts"],
                _ => &["ts", "tsx", "mts", "cts", "d.ts"],
            };
            for mext in mapped_exts {
                let cand = raw.with_extension(mext);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            if let Some(cfg) = tsconfig {
                if let (Some(out_dir), Some(root_dir)) = (&cfg.out_dir, &cfg.root_dir) {
                    if let Ok(stripped) = raw.strip_prefix(out_dir) {
                        let remapped = root_dir.join(stripped);
                        for mext in mapped_exts {
                            let cand = remapped.with_extension(mext);
                            if cand.is_file() {
                                return Some(cand);
                            }
                        }
                    }
                }
            }
            let normalized = rel.trim_start_matches("./");
            for prefix in &["dist/", "build/", "lib/", "out/"] {
                if let Some(rest) = normalized.strip_prefix(prefix) {
                    let remapped = base_dir.join("src").join(rest);
                    for mext in mapped_exts {
                        let cand = remapped.with_extension(mext);
                        if cand.is_file() {
                            return Some(cand);
                        }
                    }
                }
            }
        }
    }

    if raw.is_file() && is_ts_file(&raw) {
        return Some(raw);
    }

    let raw_str = raw.to_string_lossy();
    for ext in TS_EXTENSIONS {
        let cand = PathBuf::from(format!("{raw_str}.{ext}"));
        if cand.is_file() {
            return Some(cand);
        }
    }

    if raw.is_dir() {
        let sub_pkg = raw.join("package.json");
        if sub_pkg.is_file() {
            if let Ok(pkg) = PackageJson::from_file(&sub_pkg) {
                if let Ok(entry) = resolve_package_entry(&raw, Some(&pkg), tsconfig) {
                    return Some(entry);
                }
            }
        }
        for ext in TS_EXTENSIONS {
            let cand = raw.join(format!("index.{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    None
}

fn is_ts_file(path: &Path) -> bool {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    TS_EXTENSIONS
        .iter()
        .any(|ext| fname.ends_with(&format!(".{ext}")))
}

fn canonicalize_soft(path: &Path) -> CompilerResult<PathBuf> {
    if path.exists() {
        std::fs::canonicalize(path).map_err(|e| CompilerError::Resolve {
            specifier: path.display().to_string(),
            from: PathBuf::from("."),
            reason: format!("failed to canonicalize path: {e}"),
        })
    } else {
        Ok(path.to_path_buf())
    }
}
