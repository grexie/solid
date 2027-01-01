//! WIT import/export & `solid.toml` manifest capability inspection, transitive closure,
//! explicit `--capabilities` override validation, and deterministic tier classification.

use crate::envelope::SolidArtifact;
use crate::manifest::{AppMode, SolidManifest};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use wasmparser::{Parser, Payload};

/// Composable runtime capability pieces embedded in each `pkg-<platform>.solid-plugin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    Core,
    NetTcpTls,
    OutboundHttp,
    InboundHttp,
    Vfs,
    S3,
    Crypto,
    MlOnnx,
    Ui,
}

impl Capability {
    pub const ALL: &'static [Capability] = &[
        Capability::Core,
        Capability::NetTcpTls,
        Capability::OutboundHttp,
        Capability::InboundHttp,
        Capability::Vfs,
        Capability::S3,
        Capability::Crypto,
        Capability::MlOnnx,
        Capability::Ui,
    ];

    pub fn slug(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::NetTcpTls => "net-tcp-tls",
            Self::OutboundHttp => "outbound-http",
            Self::InboundHttp => "inbound-http",
            Self::Vfs => "vfs",
            Self::S3 => "s3",
            Self::Crypto => "crypto",
            Self::MlOnnx => "ml-onnx",
            Self::Ui => "ui",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "core" | "cli" => Ok(Self::Core),
            "net" | "net-tcp-tls" | "tcp-tls" | "tls" => Ok(Self::NetTcpTls),
            "outbound-http" | "outbound" | "http-client" | "outbound-ws" => Ok(Self::OutboundHttp),
            "inbound-http" | "inbound" | "http-server" | "inbound-ws" => Ok(Self::InboundHttp),
            "vfs" | "fs" | "filesystem" => Ok(Self::Vfs),
            "s3" | "s3-storage" | "solid-storage" => Ok(Self::S3),
            "crypto" => Ok(Self::Crypto),
            "ml" | "ml-onnx" | "onnx" => Ok(Self::MlOnnx),
            "ui" | "gui" | "widgets" => Ok(Self::Ui),
            other => bail!(
                "unknown capability '{other}'; valid capabilities: core, net-tcp-tls, outbound-http, inbound-http, vfs, s3, crypto, ml-onnx, ui"
            ),
        }
    }

    /// Direct piece dependencies in the runtime piece DAG.
    pub fn depends_on(self) -> &'static [Capability] {
        match self {
            Self::Core => &[],
            Self::NetTcpTls => &[Self::Core],
            Self::OutboundHttp => &[Self::NetTcpTls],
            Self::InboundHttp => &[Self::NetTcpTls],
            Self::Vfs => &[Self::Core],
            Self::S3 => &[Self::Vfs, Self::NetTcpTls],
            Self::Crypto => &[Self::Core],
            Self::MlOnnx => &[Self::Core],
            Self::Ui => &[Self::Core],
        }
    }

    /// C-ABI registration symbol exported by this capability's static library piece
    /// (called from linker-synthesized `solid_app_glue.o` when selected).
    pub fn register_symbol(self) -> Option<&'static str> {
        match self {
            Self::Core => None,
            Self::NetTcpTls => Some("solid_rt_register_net_tcp_tls"),
            Self::OutboundHttp => Some("solid_rt_register_outbound_http"),
            Self::InboundHttp => Some("solid_rt_register_inbound_http"),
            Self::Vfs => Some("solid_rt_register_vfs"),
            Self::S3 => Some("solid_rt_register_s3"),
            Self::Crypto => Some("solid_rt_register_crypto"),
            Self::MlOnnx => Some("solid_rt_register_ml_onnx"),
            Self::Ui => Some("solid_rt_register_ui"),
        }
    }
}

/// Computes the transitive closure of a capability set (always includes `Capability::Core`).
pub fn transitive_closure(input: &BTreeSet<Capability>) -> BTreeSet<Capability> {
    let mut out = BTreeSet::new();
    out.insert(Capability::Core);
    let mut stack: Vec<Capability> = input.iter().copied().collect();
    while let Some(cap) = stack.pop() {
        if out.insert(cap) {
            for &dep in cap.depends_on() {
                stack.push(dep);
            }
        }
    }
    out
}

/// Returns capabilities in topological link order (`core` first, dependencies before dependents).
pub fn topological_order(caps: &BTreeSet<Capability>) -> Vec<Capability> {
    let closed = transitive_closure(caps);
    let canonical = [
        Capability::Core,
        Capability::NetTcpTls,
        Capability::Vfs,
        Capability::OutboundHttp,
        Capability::InboundHttp,
        Capability::S3,
        Capability::Crypto,
        Capability::MlOnnx,
        Capability::Ui,
    ];
    canonical
        .into_iter()
        .filter(|c| closed.contains(c))
        .collect()
}

/// Maps a closed capability set to its canonical human-readable tier label.
pub fn tier_name(caps: &BTreeSet<Capability>) -> String {
    let closed = transitive_closure(caps);
    let has = |c: Capability| closed.contains(&c);
    let all_caps: BTreeSet<Capability> = Capability::ALL.iter().copied().collect();
    if closed == all_caps {
        return "full".to_string();
    }
    if closed.len() == 1 && has(Capability::Core) {
        return "cli".to_string();
    }
    let only_these = |allowed: &[Capability]| {
        closed.iter().all(|c| allowed.contains(c))
    };
    if has(Capability::Vfs) && only_these(&[Capability::Core, Capability::Vfs]) {
        return "cli-vfs".to_string();
    }
    if has(Capability::OutboundHttp)
        && !has(Capability::InboundHttp)
        && only_these(&[Capability::Core, Capability::NetTcpTls, Capability::OutboundHttp])
    {
        return "outbound-http".to_string();
    }
    if has(Capability::InboundHttp)
        && !has(Capability::OutboundHttp)
        && only_these(&[Capability::Core, Capability::NetTcpTls, Capability::InboundHttp])
    {
        return "inbound-http".to_string();
    }
    if has(Capability::InboundHttp)
        && !has(Capability::OutboundHttp)
        && has(Capability::Vfs)
        && only_these(&[
            Capability::Core,
            Capability::NetTcpTls,
            Capability::InboundHttp,
            Capability::Vfs,
        ])
    {
        return "inbound-http+vfs".to_string();
    }
    if has(Capability::InboundHttp)
        && has(Capability::OutboundHttp)
        && only_these(&[
            Capability::Core,
            Capability::NetTcpTls,
            Capability::InboundHttp,
            Capability::OutboundHttp,
            Capability::Vfs,
        ])
    {
        return if has(Capability::Vfs) {
            "http-full+vfs".to_string()
        } else {
            "http-full".to_string()
        };
    }
    let non_core: Vec<&str> = topological_order(&closed)
        .into_iter()
        .filter(|c| *c != Capability::Core && *c != Capability::NetTcpTls)
        .map(Capability::slug)
        .collect();
    if non_core.is_empty() {
        "cli".to_string()
    } else {
        non_core.join("+")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AttributionSource {
    WitImport(String),
    WitExport(String),
    Manifest(String),
    TransitiveDependency { from: Capability },
    ExplicitOverride,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityAttribution {
    pub component: String,
    pub source: AttributionSource,
    pub capability: Capability,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnsupportedImport {
    pub component: String,
    pub interface: String,
}

#[derive(Debug, Clone)]
pub struct CapabilityAnalysis {
    pub required: BTreeSet<Capability>,
    pub attributions: Vec<CapabilityAttribution>,
    pub unsupported_imports: Vec<UnsupportedImport>,
    pub exports_http: bool,
}

impl CapabilityAnalysis {
    /// Fails closed if any component imported an unsupported WIT interface.
    pub fn ensure_supported(&self) -> Result<()> {
        if let Some(first) = self.unsupported_imports.first() {
            let details: Vec<String> = self
                .unsupported_imports
                .iter()
                .map(|u| format!("component '{}' imports unsupported interface '{}'", u.component, u.interface))
                .collect();
            bail!(
                "refusing to package application with unsupported WIT import(s): {} (first: '{}' in '{}')",
                details.join("; "),
                first.interface,
                first.component
            );
        }
        Ok(())
    }

    /// Validates that an explicit `--capabilities` override (or a capability-tagged `--stub`)
    /// satisfies every detected required capability, naming the exact missing capability,
    /// component, and WIT import/export or manifest setting if insufficient.
    pub fn validate_against_allowed(&self, allowed_raw: &BTreeSet<Capability>, source_desc: &str) -> Result<BTreeSet<Capability>> {
        self.ensure_supported()?;
        let allowed = transitive_closure(allowed_raw);
        for req in &self.required {
            if !allowed.contains(req) {
                let reason = self
                    .attributions
                    .iter()
                    .find(|a| a.capability == *req)
                    .map(|a| match &a.source {
                        AttributionSource::WitImport(i) => {
                            format!("component '{}' imports WIT interface '{i}'", a.component)
                        }
                        AttributionSource::WitExport(e) => {
                            format!("component '{}' exports WIT interface '{e}'", a.component)
                        }
                        AttributionSource::Manifest(m) => {
                            format!("manifest setting '{m}' in '{}'", a.component)
                        }
                        AttributionSource::TransitiveDependency { from } => {
                            format!("required transitively by capability '{}' for '{}'", from.slug(), a.component)
                        }
                        AttributionSource::ExplicitOverride => "explicit override".to_string(),
                    })
                    .unwrap_or_else(|| "required by application".to_string());
                bail!(
                    "refusing to package: {source_desc} lacks required capability '{}' ({reason})",
                    req.slug()
                );
            }
        }
        Ok(allowed)
    }

    pub fn format_verbose_report(&self, final_caps: &BTreeSet<Capability>) -> String {
        let mut out = String::new();
        let ordered = topological_order(final_caps);
        let cap_list: Vec<&str> = ordered.iter().map(|c| c.slug()).collect();
        out.push_str(&format!(
            "Capability analysis: tier={}, capabilities={}\n",
            tier_name(final_caps),
            cap_list.join(",")
        ));
        for a in &self.attributions {
            let src = match &a.source {
                AttributionSource::WitImport(i) => format!("WIT import {i}"),
                AttributionSource::WitExport(e) => format!("WIT export {e}"),
                AttributionSource::Manifest(m) => format!("manifest {m}"),
                AttributionSource::TransitiveDependency { from } => {
                    format!("dependency of {}", from.slug())
                }
                AttributionSource::ExplicitOverride => "explicit --capabilities override".to_string(),
            };
            out.push_str(&format!(
                "  - {:<14} <= {} ({})\n",
                a.capability.slug(),
                a.component,
                src
            ));
        }
        out
    }
}

fn strip_wit_version(iface: &str) -> &str {
    iface.split('@').next().unwrap_or(iface)
}

fn classify_wit_import(iface: &str) -> Option<Capability> {
    let base = strip_wit_version(iface);
    if base.starts_with("wasi:cli/")
        || base.starts_with("wasi:clocks/")
        || base.starts_with("wasi:random/")
        || base.starts_with("wasi:io/")
        || base.starts_with("solid:supervisor/")
    {
        return Some(Capability::Core);
    }
    if base == "wasi:http/types" {
        return Some(Capability::NetTcpTls);
    }
    if base == "wasi:http/outgoing-handler" || base == "solid:net/websocket" {
        return Some(Capability::OutboundHttp);
    }
    if base == "wasi:http/incoming-handler" {
        return Some(Capability::InboundHttp);
    }
    if base.starts_with("wasi:filesystem/") {
        return Some(Capability::Vfs);
    }
    if base.starts_with("solid:storage/") {
        return Some(Capability::S3);
    }
    if base.starts_with("solid:crypto/") {
        return Some(Capability::Crypto);
    }
    if base.starts_with("solid:ml/") {
        return Some(Capability::MlOnnx);
    }
    if base.starts_with("solid:ui/") {
        return Some(Capability::Ui);
    }
    None
}

/// Inspects a single WebAssembly component (raw `.wasm` or `.solid` envelope) and appends
/// its required capabilities, attributions, and any unsupported imports.
pub fn inspect_component_capabilities(
    component_name: &str,
    raw_bytes: &[u8],
    analysis: &mut CapabilityAnalysis,
) -> Result<()> {
    let comp_bytes = if SolidArtifact::is_solid_envelope(raw_bytes) {
        SolidArtifact::from_bytes(raw_bytes)
            .with_context(|| format!("failed to parse .solid artifact '{component_name}'"))?
            .component_bytes
    } else {
        raw_bytes.to_vec()
    };

    let mut depth: u32 = 0;
    let mut direct_caps = BTreeSet::new();
    direct_caps.insert(Capability::Core);

    for payload in Parser::new(0).parse_all(&comp_bytes) {
        let payload = payload.with_context(|| {
            format!("failed to parse WebAssembly component '{component_name}' for capability inspection")
        })?;
        match payload {
            Payload::Version { .. } => {
                depth += 1;
            }
            Payload::End(_) => {
                depth = depth.saturating_sub(1);
            }
            Payload::ComponentImportSection(reader) if depth == 1 => {
                for imp in reader {
                    let imp = imp?;
                    let iface = imp.name.0;
                    if let Some(cap) = classify_wit_import(iface) {
                        direct_caps.insert(cap);
                        analysis.attributions.push(CapabilityAttribution {
                            component: component_name.to_string(),
                            source: AttributionSource::WitImport(iface.to_string()),
                            capability: cap,
                        });
                    } else {
                        analysis.unsupported_imports.push(UnsupportedImport {
                            component: component_name.to_string(),
                            interface: iface.to_string(),
                        });
                    }
                }
            }
            Payload::ComponentExportSection(reader) if depth == 1 => {
                for exp in reader {
                    let exp = exp?;
                    let name = exp.name.0;
                    if strip_wit_version(name) == "wasi:http/incoming-handler" {
                        analysis.exports_http = true;
                        direct_caps.insert(Capability::InboundHttp);
                        analysis.attributions.push(CapabilityAttribution {
                            component: component_name.to_string(),
                            source: AttributionSource::WitExport(name.to_string()),
                            capability: Capability::InboundHttp,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    // Add transitive dependencies with clear attribution
    let closed = transitive_closure(&direct_caps);
    for cap in &closed {
        if !direct_caps.contains(cap) {
            if let Some(parent) = direct_caps
                .iter()
                .find(|p| transitive_closure(&BTreeSet::from([**p])).contains(cap))
            {
                analysis.attributions.push(CapabilityAttribution {
                    component: component_name.to_string(),
                    source: AttributionSource::TransitiveDependency { from: *parent },
                    capability: *cap,
                });
            }
        }
        analysis.required.insert(*cap);
    }
    Ok(())
}

/// Inspects EVERY component in a package (`modules` map) PLUS its `SolidManifest` settings
/// (`[embed].mounts`, `[storage].s3_mounts`, `[app].mode`) and computes the union & transitive closure.
pub fn analyze_package_capabilities(
    manifest: &SolidManifest,
    modules: &BTreeMap<String, Vec<u8>>,
) -> Result<CapabilityAnalysis> {
    let mut analysis = CapabilityAnalysis {
        required: BTreeSet::from([Capability::Core]),
        attributions: Vec::new(),
        unsupported_imports: Vec::new(),
        exports_http: false,
    };

    for (mod_name, mod_bytes) in modules {
        inspect_component_capabilities(mod_name, mod_bytes, &mut analysis)?;
    }

    if !manifest.embed.mounts.is_empty() {
        analysis.required.insert(Capability::Vfs);
        analysis.attributions.push(CapabilityAttribution {
            component: manifest.app.name.clone(),
            source: AttributionSource::Manifest("embed.mounts".to_string()),
            capability: Capability::Vfs,
        });
    }

    if let Some(ref storage) = manifest.storage {
        if !storage.s3_mounts.is_empty() {
            analysis.required.insert(Capability::S3);
            analysis.attributions.push(CapabilityAttribution {
                component: manifest.app.name.clone(),
                source: AttributionSource::Manifest("storage.s3_mounts".to_string()),
                capability: Capability::S3,
            });
        }
    }

    if matches!(manifest.app.mode, AppMode::Gui | AppMode::Dom) {
        analysis.required.insert(Capability::Ui);
        analysis.attributions.push(CapabilityAttribution {
            component: manifest.app.name.clone(),
            source: AttributionSource::Manifest(format!("app.mode={:?}", manifest.app.mode)),
            capability: Capability::Ui,
        });
    }

    // Recompute full transitive closure across all components + manifest settings.
    let closed = transitive_closure(&analysis.required);
    for cap in &closed {
        if !analysis.required.contains(cap) {
            if let Some(parent) = analysis
                .required
                .iter()
                .find(|p| transitive_closure(&BTreeSet::from([**p])).contains(cap))
            {
                analysis.attributions.push(CapabilityAttribution {
                    component: manifest.app.name.clone(),
                    source: AttributionSource::TransitiveDependency { from: *parent },
                    capability: *cap,
                });
            }
        }
    }
    analysis.required = closed;

    Ok(analysis)
}

/// Parses a comma-separated `--capabilities` CLI flag into a closed capability set.
pub fn parse_capabilities_flag(raw: &str) -> Result<BTreeSet<Capability>> {
    let mut out = BTreeSet::new();
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.insert(Capability::parse(tok)?);
    }
    if out.is_empty() {
        bail!("--capabilities list must not be empty");
    }
    Ok(transitive_closure(&out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transitive_closure_and_tiers_work_correctly() {
        let s3_only = BTreeSet::from([Capability::S3]);
        let closed = transitive_closure(&s3_only);
        assert!(closed.contains(&Capability::Core));
        assert!(closed.contains(&Capability::Vfs));
        assert!(closed.contains(&Capability::NetTcpTls));
        assert!(closed.contains(&Capability::S3));
        assert!(!closed.contains(&Capability::InboundHttp));
        assert!(!closed.contains(&Capability::OutboundHttp));

        assert_eq!(tier_name(&BTreeSet::from([Capability::Core])), "cli");
        assert_eq!(
            tier_name(&BTreeSet::from([Capability::OutboundHttp])),
            "outbound-http"
        );
        assert_eq!(
            tier_name(&BTreeSet::from([Capability::InboundHttp])),
            "inbound-http"
        );
        assert_eq!(
            tier_name(&Capability::ALL.iter().copied().collect()),
            "full"
        );
    }
}
