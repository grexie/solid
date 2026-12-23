use crate::error::CompilerResult;
#[cfg(any(feature = "native", feature = "plugin"))]
use crate::error::CompilerError;
#[cfg(feature = "native")]
pub use solid_pkg::SolidManifest;
use std::path::Path;

#[cfg(not(feature = "native"))]
#[derive(Debug, Clone, Default)]
pub struct SolidAppStub {
    pub name: String,
}

#[cfg(not(feature = "native"))]
#[derive(Debug, Clone, Default)]
pub struct SolidManifest {
    pub app: SolidAppStub,
    /// Preserved raw JSON representation when compiled inside a `.solid-plugin` WASI language host,
    /// allowing the native `solid` runtime to reconstruct the full `solid_pkg::SolidManifest`.
    #[cfg(feature = "plugin")]
    pub raw_json: Option<serde_json::Value>,
    /// Preserved raw TOML representation when loaded from `solid.toml`, `Cargo.toml`, or `pyproject.toml`.
    #[cfg(feature = "plugin")]
    pub raw_toml: Option<String>,
}

/// Sanitizes a package/crate/module name (e.g. `@scope/my-app` -> `my-app`) for artifact filenames.
pub fn sanitize_artifact_name(raw: &str) -> String {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "app".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Parses a `SolidManifest` from a JSON value (e.g. `package.json`'s `"solid"` key),
/// filling in default `app.name` and `app.entry` if omitted.
#[cfg(feature = "native")]
pub fn manifest_from_json_value(
    val: &serde_json::Value,
    default_name: &str,
) -> CompilerResult<Option<SolidManifest>> {
    let default_entry = format!("{}.solid", sanitize_artifact_name(default_name));
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(toml_str) => {
            let mut tv: toml::Value = toml::from_str(toml_str).map_err(|e| {
                CompilerError::Manifest(format!("failed to parse embedded solid TOML string: {e}"))
            })?;
            ensure_toml_app_defaults(&mut tv, default_name, &default_entry);
            let m: SolidManifest = tv.try_into().map_err(|e| {
                CompilerError::Manifest(format!("invalid Solid manifest TOML string: {e}"))
            })?;
            Ok(Some(m))
        }
        serde_json::Value::Object(obj) => {
            let mut normalized = serde_json::Value::Object(obj.clone());
            ensure_json_app_defaults(&mut normalized, default_name, &default_entry);
            let m: SolidManifest = serde_json::from_value(normalized).map_err(|e| {
                CompilerError::Manifest(format!("invalid Solid manifest object: {e}"))
            })?;
            Ok(Some(m))
        }
        other => Err(CompilerError::Manifest(format!(
            "solid manifest value must be an object or TOML string, got {other}"
        ))),
    }
}

#[cfg(all(not(feature = "native"), feature = "plugin", feature = "lang-typescript"))]
pub fn manifest_from_json_value(
    val: &serde_json::Value,
    default_name: &str,
) -> CompilerResult<Option<SolidManifest>> {
    match val {
        serde_json::Value::Null => Ok(None),
        serde_json::Value::String(toml_str) => {
            let name = toml::from_str::<toml::Value>(toml_str)
                .ok()
                .and_then(|v| v.get("app")?.get("name")?.as_str().map(|s| s.to_string()))
                .unwrap_or_else(|| default_name.to_string());
            Ok(Some(SolidManifest {
                app: SolidAppStub { name },
                raw_json: None,
                raw_toml: Some(toml_str.clone()),
            }))
        }
        serde_json::Value::Object(obj) => {
            let name = obj
                .get("app")
                .and_then(|a| a.get("name"))
                .and_then(|n| n.as_str())
                .unwrap_or(default_name)
                .to_string();
            Ok(Some(SolidManifest {
                app: SolidAppStub { name },
                raw_json: Some(val.clone()),
                raw_toml: None,
            }))
        }
        other => Err(CompilerError::Manifest(format!(
            "solid manifest value must be an object or TOML string, got {other}"
        ))),
    }
}

#[cfg(all(not(feature = "native"), not(feature = "plugin"), feature = "lang-typescript"))]
pub fn manifest_from_json_value(
    _val: &serde_json::Value,
    _default_name: &str,
) -> CompilerResult<Option<SolidManifest>> {
    Ok(None)
}

/// Parses a `SolidManifest` from a `toml::Value` table (e.g. `Cargo.toml` `[package.metadata.solid]`
/// or `pyproject.toml` `[tool.solid]`), filling in default `app.name` and `app.entry` if omitted.
#[cfg(feature = "native")]
pub fn manifest_from_toml_value(
    val: &toml::Value,
    default_name: &str,
) -> CompilerResult<SolidManifest> {
    let default_entry = format!("{}.solid", sanitize_artifact_name(default_name));
    let mut cloned = val.clone();
    ensure_toml_app_defaults(&mut cloned, default_name, &default_entry);
    cloned
        .try_into()
        .map_err(|e| CompilerError::Manifest(format!("invalid Solid manifest table: {e}")))
}

#[cfg(all(not(feature = "native"), feature = "plugin"))]
pub fn manifest_from_toml_value(
    val: &toml::Value,
    default_name: &str,
) -> CompilerResult<SolidManifest> {
    let name = val
        .get("app")
        .and_then(|a| a.get("name"))
        .and_then(|n| n.as_str())
        .unwrap_or(default_name)
        .to_string();
    let raw_toml = toml::to_string(val)
        .map_err(|e| CompilerError::Manifest(format!("failed to serialize solid manifest TOML: {e}")))?;
    Ok(SolidManifest {
        app: SolidAppStub { name },
        raw_json: None,
        raw_toml: Some(raw_toml),
    })
}

#[cfg(all(
    not(feature = "native"),
    not(feature = "plugin"),
    any(feature = "lang-rust", feature = "lang-python")
))]
pub fn manifest_from_toml_value(
    _val: &toml::Value,
    default_name: &str,
) -> CompilerResult<SolidManifest> {
    Ok(SolidManifest {
        app: SolidAppStub {
            name: default_name.to_string(),
        },
    })
}

/// Loads a sibling `solid.toml` file in `project_root` if one exists.
#[cfg(any(feature = "native", feature = "plugin"))]
pub fn load_sibling_solid_toml(
    project_root: &Path,
    default_name: &str,
) -> CompilerResult<Option<SolidManifest>> {
    let path = project_root.join("solid.toml");
    if !path.is_file() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(&path)
        .map_err(|e| CompilerError::Manifest(format!("failed to read {}: {e}", path.display())))?;
    let val: toml::Value = toml::from_str(&raw)
        .map_err(|e| CompilerError::Manifest(format!("failed to parse {}: {e}", path.display())))?;
    manifest_from_toml_value(&val, default_name).map(Some)
}

#[cfg(not(any(feature = "native", feature = "plugin")))]
pub fn load_sibling_solid_toml(
    _project_root: &Path,
    _default_name: &str,
) -> CompilerResult<Option<SolidManifest>> {
    Ok(None)
}

#[cfg(feature = "native")]
fn ensure_json_app_defaults(
    root: &mut serde_json::Value,
    default_name: &str,
    default_entry: &str,
) {
    let Some(map) = root.as_object_mut() else {
        return;
    };
    let app = map
        .entry("app".to_string())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if let Some(app_map) = app.as_object_mut() {
        if !app_map.contains_key("name") {
            app_map.insert(
                "name".to_string(),
                serde_json::Value::String(default_name.to_string()),
            );
        }
        if !app_map.contains_key("entry") {
            app_map.insert(
                "entry".to_string(),
                serde_json::Value::String(default_entry.to_string()),
            );
        }
    }
}

#[cfg(feature = "native")]
fn ensure_toml_app_defaults(root: &mut toml::Value, default_name: &str, default_entry: &str) {
    let Some(table) = root.as_table_mut() else {
        return;
    };
    let app = table
        .entry("app".to_string())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    if let Some(app_tbl) = app.as_table_mut() {
        if !app_tbl.contains_key("name") {
            app_tbl.insert(
                "name".to_string(),
                toml::Value::String(default_name.to_string()),
            );
        }
        if !app_tbl.contains_key("entry") {
            app_tbl.insert(
                "entry".to_string(),
                toml::Value::String(default_entry.to_string()),
            );
        }
    }
}

/// Strips `//` line comments, `/* ... */` block comments, and trailing commas from JSONC.
pub fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                no_comments.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
        } else if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    let s = String::from_utf8_lossy(&no_comments);
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(chars.len());
    let mut in_str = false;
    let mut j = 0;
    while j < chars.len() {
        let c = chars[j];
        if in_str {
            out.push(c);
            if c == '\\' && j + 1 < chars.len() {
                j += 1;
                out.push(chars[j]);
            } else if c == '"' {
                in_str = false;
            }
            j += 1;
            continue;
        }
        if c == '"' {
            in_str = true;
            out.push(c);
            j += 1;
            continue;
        }
        if c == ',' {
            let mut k = j + 1;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            if k < chars.len() && (chars[k] == '}' || chars[k] == ']') {
                j += 1;
                continue;
            }
        }
        out.push(c);
        j += 1;
    }
    out
}
