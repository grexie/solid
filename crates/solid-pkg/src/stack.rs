//! `solid-stack.yml` / `solid-stack.yaml` multi-service stack manifest, commentable/expandable
//! `.env` loader (`env_files`), expandable environment variable resolver, Docker-style volumes,
//! and virtual network (`vnet`) name resolution with precedence ordering.
//!
//! Shared by both the open-source `solid` CLI (local stack runner & `solid deploy`) and
//! `solid-hosted` (atomic cloud stack deployments, S3 stack volumes, and central `solid-vnet` routing).

use anyhow::{bail, Context, Result};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

/// Canonical filenames searched when deploying or running a stack directory.
pub const STACK_FILENAMES: &[&str] = &["solid-stack.yml", "solid-stack.yaml"];

/// Parsed `solid-stack.yml` / `solid-stack.yaml` manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SolidStackManifest {
    /// Optional schema version string (e.g. `"1"`).
    #[serde(default)]
    pub version: Option<String>,
    /// Optional explicit stack name (defaults to directory name when loaded from disk).
    #[serde(default)]
    pub name: Option<String>,
    /// Optional stack-level `.env` files loaded in order (first has least precedence).
    #[serde(default, alias = "env_file")]
    pub env_files: EnvFilesSpec,
    /// Optional stack-level expandable environment variables (override `env_files`).
    #[serde(default, alias = "env")]
    pub environment: EnvironmentSpec,
    /// Declared virtual networks in YAML order (first has least precedence for naming).
    /// `default` exposes attached services publicly; all other networks are internal-only.
    #[serde(default, deserialize_with = "deserialize_ordered_networks")]
    pub networks: Vec<(String, StackNetworkConfig)>,
    /// Declared named stack volumes (mapped to S3 `solid-hosted-stack-volumes/<user>/<stack>/<vol>`
    /// on `solid-hosted`, or local persistent dirs under `.solid-volumes/<stack>/<vol>` locally).
    #[serde(default)]
    pub volumes: BTreeMap<String, StackVolumeConfig>,
    /// Services belonging to this stack.
    pub services: BTreeMap<String, StackServiceSpec>,
}

/// Configuration for a declared virtual network in `networks:`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackNetworkConfig {
    /// Whether this network is internal-only. Defaults to `false` ONLY for `"default"`,
    /// and `true` for every other network name.
    #[serde(default)]
    pub internal: Option<bool>,
    /// Optional custom driver / label metadata.
    #[serde(default)]
    pub driver: Option<String>,
}

impl StackNetworkConfig {
    /// Returns `true` if services attached to `network_name` are exposed publicly.
    /// The `"default"` network is public by default; all other named networks are internal.
    pub fn is_public(&self, network_name: &str) -> bool {
        if let Some(internal) = self.internal {
            !internal
        } else {
            network_name == "default"
        }
    }
}

/// Configuration for a declared top-level volume in `volumes:`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackVolumeConfig {
    #[serde(default)]
    pub driver: Option<String>,
    #[serde(default)]
    pub external: bool,
}

/// Per-service specification inside `services:`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackServiceSpec {
    /// Path to a `.solid` file, a `solid.toml` manifest, or a directory containing `solid.toml`.
    #[serde(default, alias = "image")]
    pub solid: Option<String>,
    /// Path to a directory or `solid.toml` to build automatically into a `.solid` bundle.
    #[serde(default, alias = "manifest")]
    pub build: Option<String>,
    /// Optional virtual network hostname (defaults to the service name when omitted).
    #[serde(default)]
    pub hostname: Option<String>,
    /// Virtual networks this service connects to in precedence order (first has least precedence).
    /// Defaults to `["default"]` when omitted.
    #[serde(default, deserialize_with = "deserialize_service_networks")]
    pub networks: Option<Vec<ServiceNetworkAttachment>>,
    /// Volume mounts in Docker short (`"vol:/data:ro"`) or long object form.
    #[serde(default)]
    pub volumes: Vec<ServiceVolumeMount>,
    /// Service-level `.env` files in precedence order (first has least precedence).
    #[serde(default, alias = "env_file")]
    pub env_files: EnvFilesSpec,
    /// Service-level expandable environment variables (expands against `env_files` first,
    /// then system env vars; overrides `env_files` entries).
    #[serde(default, alias = "env")]
    pub environment: EnvironmentSpec,
    /// Optional list of env var keys that should be stored as write-only secrets on `solid-hosted`.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Optional bind address (e.g. `"80"`, `"0.0.0.0:80"` -> routes to TLS bind, or `"127.0.0.1:8080"` for local dev).
    /// Public binds ONLY permit port 80 (which routes to a TLS bind).
    #[serde(default)]
    pub bind: Option<String>,
    /// Optional port bindings (e.g. `["80"]`, `["80:8080"]`, or local loopback `["127.0.0.1:3000"]`).
    /// Public port bindings ONLY permit port 80 (which routes to a TLS bind).
    #[serde(default)]
    pub ports: Vec<String>,
    /// Whether this service may make external internet egress calls via bastion/host.
    #[serde(default, alias = "allow_egress_tunnel")]
    pub allow_egress: bool,
    /// Optional custom public hostnames to attach on `solid-hosted`.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Optional per-request fuel override (local runner / hint).
    #[serde(default)]
    pub fuel: Option<u64>,
    /// Optional per-request timeout in ms (local runner / hint).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Optional max linear memory bytes (local runner / hint).
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
}

impl StackServiceSpec {
    /// Effective virtual network hostname (`hostname` if set, otherwise `service_name`).
    pub fn effective_hostname(&self, service_name: &str) -> String {
        self.hostname
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(service_name)
            .to_ascii_lowercase()
    }

    /// Ordered network attachments (first = least precedence). Defaults to `["default"]`.
    pub fn effective_networks(&self) -> Vec<ServiceNetworkAttachment> {
        match &self.networks {
            Some(list) => list.clone(),
            None => vec![ServiceNetworkAttachment {
                name: "default".to_string(),
                aliases: Vec::new(),
            }],
        }
    }

    /// Source path (`solid` or `build`) for loading or auto-building the service's `.solid` bundle.
    pub fn source_path(&self) -> Option<&str> {
        self.solid
            .as_deref()
            .or(self.build.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

/// Network attachment for a service (preserves order from YAML).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceNetworkAttachment {
    pub name: String,
    #[serde(default)]
    pub aliases: Vec<String>,
}

/// Volume mount specification on a service (supports `"vol:/data"`, `"vol:/data:ro"`, and object form).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceVolumeMount {
    /// Named stack volume (from top-level `volumes:`) or local bind path (local CLI only).
    pub source: String,
    /// Absolute container/VFS mount target path (e.g. `"/data"`).
    pub target: String,
    /// Read-only flag (`:ro` or `read_only: true`).
    pub read_only: bool,
}

impl<'de> Deserialize<'de> for ServiceVolumeMount {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawVol {
            Short(String),
            Long {
                source: String,
                target: String,
                #[serde(default, alias = "readonly", alias = "ro")]
                read_only: bool,
            },
        }

        match RawVol::deserialize(deserializer)? {
            RawVol::Short(s) => parse_volume_short_spec(&s).map_err(de::Error::custom),
            RawVol::Long {
                source,
                target,
                read_only,
            } => Ok(ServiceVolumeMount {
                source: source.trim().to_string(),
                target: target.trim().to_string(),
                read_only,
            }),
        }
    }
}

/// Parsed service `bind` or `ports` specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedBindSpec {
    /// Raw string from `solid-stack.yml`.
    pub raw: String,
    /// Bound host IP/interface (`None` means wildcard public `0.0.0.0`).
    pub host: Option<String>,
    /// External/published port.
    pub external_port: u16,
    /// Optional container/internal port (for `80:8080` mappings).
    pub target_port: Option<u16>,
    /// `true` if bound to loopback (`127.0.0.1`, `::1`, `localhost`), `false` if public.
    pub is_loopback: bool,
}

impl ParsedBindSpec {
    /// Returns `true` if this is a public (non-loopback) bind.
    pub fn is_public(&self) -> bool {
        !self.is_loopback
    }

    /// Returns `true` when this public bind routes HTTP port 80 to a TLS bind (443 / `https://`).
    pub fn routes_to_tls(&self) -> bool {
        self.is_public() && self.external_port == 80
    }
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if trimmed == "localhost" {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// Parses and validates a service `bind:` or `ports:` entry.
///
/// Security rule: **Public (non-loopback) binds ONLY permit port `80`**, which routes to a TLS bind.
/// Loopback binds (`127.0.0.1:<port>`, `[::1]:<port>`, `localhost:<port>`) allow any port for local dev.
pub fn parse_bind_spec(raw: &str) -> Result<ParsedBindSpec> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("bind/port specification must not be empty");
    }

    // Supported forms:
    // - "80"
    // - ":80"
    // - "80:8080"
    // - "0.0.0.0:80" / "127.0.0.1:8080" / "localhost:3000"
    // - "0.0.0.0:80:8080" / "127.0.0.1:8080:80"
    // - "[::]:80" / "[::1]:8080" / "[::]:80:8080"
    let (host, external_port, target_port) = if let Some(rest) = s.strip_prefix('[') {
        let Some((v6_host, after_bracket)) = rest.split_once(']') else {
            bail!("invalid IPv6 bind '{raw}': missing closing ']'");
        };
        let after = after_bracket
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 bind '{raw}': missing ':port'"))?;
        if let Some((ext, tgt)) = after.split_once(':') {
            (
                Some(format!("[{v6_host}]")),
                ext.parse::<u16>()
                    .with_context(|| format!("invalid external port in '{raw}'"))?,
                Some(
                    tgt.parse::<u16>()
                        .with_context(|| format!("invalid target port in '{raw}'"))?,
                ),
            )
        } else {
            (
                Some(format!("[{v6_host}]")),
                after
                    .parse::<u16>()
                    .with_context(|| format!("invalid port in '{raw}'"))?,
                None,
            )
        }
    } else if let Some(port_only) = s.strip_prefix(':') {
        (
            None,
            port_only
                .parse::<u16>()
                .with_context(|| format!("invalid port in '{raw}'"))?,
            None,
        )
    } else if let Ok(port) = s.parse::<u16>() {
        (None, port, None)
    } else {
        let parts: Vec<&str> = s.split(':').collect();
        match parts.as_slice() {
            [a, b] => {
                if let Ok(ext) = a.parse::<u16>() {
                    let tgt = b
                        .parse::<u16>()
                        .with_context(|| format!("invalid target port in '{raw}'"))?;
                    (None, ext, Some(tgt))
                } else {
                    let ext = b
                        .parse::<u16>()
                        .with_context(|| format!("invalid port in '{raw}'"))?;
                    (Some((*a).to_string()), ext, None)
                }
            }
            [h, ext, tgt] => (
                Some((*h).to_string()),
                ext.parse::<u16>()
                    .with_context(|| format!("invalid external port in '{raw}'"))?,
                Some(
                    tgt.parse::<u16>()
                        .with_context(|| format!("invalid target port in '{raw}'"))?,
                ),
            ),
            _ => bail!("invalid bind/port specification '{raw}'"),
        }
    };

    let is_loopback = host.as_deref().map(is_loopback_host).unwrap_or(false);
    if !is_loopback && external_port != 80 {
        bail!(
            "public bind '{raw}' on port {external_port} is not allowed: public bind only permits port 80 (which routes to a TLS bind)"
        );
    }

    Ok(ParsedBindSpec {
        raw: s.to_string(),
        host,
        external_port,
        target_port,
        is_loopback,
    })
}

/// Validates a `SocketAddr` for `--bind`: loopback addresses allow any port; public (non-loopback)
/// addresses ONLY allow port `80` (which routes to a TLS bind).
pub fn validate_bind_socket_addr(addr: std::net::SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() && addr.port() != 80 {
        bail!(
            "public bind '{addr}' is not allowed: public bind only permits port 80 (which routes to a TLS bind); use 127.0.0.1:{} for loopback-only binding",
            addr.port()
        );
    }
    Ok(())
}

/// Parses Docker-style volume strings: `"vol:/data"`, `"vol:/data:ro"`, `"vol:/data:rw"`.
pub fn parse_volume_short_spec(spec: &str) -> Result<ServiceVolumeMount> {
    let parts: Vec<&str> = spec.split(':').collect();
    match parts.as_slice() {
        [src, tgt] => Ok(ServiceVolumeMount {
            source: src.trim().to_string(),
            target: tgt.trim().to_string(),
            read_only: false,
        }),
        [src, tgt, mode] => {
            let m = mode.trim().to_ascii_lowercase();
            let read_only = match m.as_str() {
                "ro" | "readonly" => true,
                "rw" | "readwrite" | "" => false,
                other => bail!("invalid volume mode '{other}' in '{spec}' (expected 'ro' or 'rw')"),
            };
            Ok(ServiceVolumeMount {
                source: src.trim().to_string(),
                target: tgt.trim().to_string(),
                read_only,
            })
        }
        _ => bail!("invalid volume mount '{spec}' (expected 'source:/target' or 'source:/target:ro')"),
    }
}

/// `env_files:` accepts either a single path string or a list of paths (first = least precedence).
#[derive(Debug, Clone, Default, Serialize)]
pub struct EnvFilesSpec(pub Vec<String>);

impl EnvFilesSpec {
    pub fn as_slice(&self) -> &[String] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for EnvFilesSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Single(String),
            Many(Vec<String>),
        }
        match Option::<Raw>::deserialize(deserializer)? {
            None => Ok(Self(Vec::new())),
            Some(Raw::Single(s)) => Ok(Self(vec![s])),
            Some(Raw::Many(v)) => Ok(Self(v)),
        }
    }
}

/// Entry inside an `environment:` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvSpecEntry {
    pub key: String,
    /// `Some(raw)` for explicit `KEY: val` / `KEY=val`, `None` for bare `KEY` (inherit from env_files/system).
    pub value: Option<String>,
}

/// `environment:` accepts either a YAML map (`KEY: val`) or a list (`- KEY=val` / `- KEY`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct EnvironmentSpec(pub Vec<EnvSpecEntry>);

impl EnvironmentSpec {
    pub fn entries(&self) -> &[EnvSpecEntry] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for EnvironmentSpec {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvVisitor;

        impl<'de> Visitor<'de> for EnvVisitor {
            type Value = EnvironmentSpec;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of KEY: VALUE or a sequence of KEY=VALUE strings")
            }

            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(EnvironmentSpec::default())
            }

            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(EnvironmentSpec::default())
            }

            fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some(item) = seq.next_element::<String>()? {
                    if let Some((k, v)) = item.split_once('=') {
                        entries.push(EnvSpecEntry {
                            key: k.trim().to_string(),
                            value: Some(v.to_string()),
                        });
                    } else {
                        entries.push(EnvSpecEntry {
                            key: item.trim().to_string(),
                            value: None,
                        });
                    }
                }
                Ok(EnvironmentSpec(entries))
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut entries = Vec::new();
                while let Some((k, v)) = map.next_entry::<String, serde_yaml::Value>()? {
                    let val = match v {
                        serde_yaml::Value::Null => None,
                        serde_yaml::Value::String(s) => Some(s),
                        serde_yaml::Value::Bool(b) => Some(b.to_string()),
                        serde_yaml::Value::Number(n) => Some(n.to_string()),
                        other => {
                            return Err(de::Error::custom(format!(
                                "environment variable '{k}' must be a scalar, got {other:?}"
                            )))
                        }
                    };
                    entries.push(EnvSpecEntry {
                        key: k.trim().to_string(),
                        value: val,
                    });
                }
                Ok(EnvironmentSpec(entries))
            }
        }

        deserializer.deserialize_any(EnvVisitor)
    }
}

fn deserialize_ordered_networks<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<(String, StackNetworkConfig)>, D::Error>
where
    D: Deserializer<'de>,
{
    struct NetsVisitor;

    impl<'de> Visitor<'de> for NetsVisitor {
        type Value = Vec<(String, StackNetworkConfig)>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map or list of virtual network definitions")
        }

        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some(name) = seq.next_element::<String>()? {
                out.push((name, StackNetworkConfig::default()));
            }
            Ok(out)
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some((k, v)) = map.next_entry::<String, Option<StackNetworkConfig>>()? {
                out.push((k, v.unwrap_or_default()));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(NetsVisitor)
}

fn deserialize_service_networks<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<ServiceNetworkAttachment>>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize, Default)]
    struct NetMapOpts {
        #[serde(default)]
        aliases: Vec<String>,
    }

    struct SvcNetsVisitor;

    impl<'de> Visitor<'de> for SvcNetsVisitor {
        type Value = Option<Vec<ServiceNetworkAttachment>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of network names or a map of network_name: { aliases: [...] }")
        }

        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some(name) = seq.next_element::<String>()? {
                out.push(ServiceNetworkAttachment {
                    name: name.trim().to_string(),
                    aliases: Vec::new(),
                });
            }
            Ok(Some(out))
        }

        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = Vec::new();
            while let Some((name, opts)) = map.next_entry::<String, Option<NetMapOpts>>()? {
                out.push(ServiceNetworkAttachment {
                    name: name.trim().to_string(),
                    aliases: opts.unwrap_or_default().aliases,
                });
            }
            Ok(Some(out))
        }
    }

    deserializer.deserialize_any(SvcNetsVisitor)
}

/// Resolved virtual network topology for a stack, used by both `solid-vnet` and the local CLI runner.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StackVnetTopology {
    /// Declared networks in precedence order (first has least precedence).
    pub network_order: Vec<String>,
    /// Whether each network is public (`true` for `default`, `false` for internal networks).
    pub network_public: BTreeMap<String, bool>,
    /// Per-network hostname -> service_name table.
    /// Within a network, services are registered by their effective hostname (`hostname` or service name)
    /// plus any explicit aliases.
    pub network_hosts: BTreeMap<String, BTreeMap<String, String>>,
    /// Per-service ordered list of connected networks (first has least precedence).
    pub service_networks: BTreeMap<String, Vec<String>>,
    /// Per-service effective virtual network hostname.
    pub service_hostnames: BTreeMap<String, String>,
}

impl StackVnetTopology {
    /// Builds the virtual network topology from a validated `SolidStackManifest`.
    pub fn from_manifest(manifest: &SolidStackManifest) -> Self {
        let mut topo = Self::default();
        let mut seen_nets = BTreeSet::new();

        for (net_name, cfg) in &manifest.networks {
            if seen_nets.insert(net_name.clone()) {
                topo.network_order.push(net_name.clone());
            }
            topo.network_public
                .insert(net_name.clone(), cfg.is_public(net_name));
            topo.network_hosts.entry(net_name.clone()).or_default();
        }

        // Ensure implicit "default" network exists if any service connects to it.
        for (svc_name, svc) in &manifest.services {
            let eff_host = svc.effective_hostname(svc_name);
            topo.service_hostnames
                .insert(svc_name.clone(), eff_host.clone());
            let mut attached = Vec::new();
            for att in svc.effective_networks() {
                if seen_nets.insert(att.name.clone()) {
                    topo.network_order.push(att.name.clone());
                    topo.network_public
                        .insert(att.name.clone(), att.name == "default");
                }
                attached.push(att.name.clone());
                let hosts = topo.network_hosts.entry(att.name.clone()).or_default();
                hosts.insert(eff_host.clone(), svc_name.clone());
                for alias in &att.aliases {
                    let clean = alias.trim().to_ascii_lowercase();
                    if !clean.is_empty() {
                        hosts.insert(clean, svc_name.clone());
                    }
                }
            }
            topo.service_networks.insert(svc_name.clone(), attached);
        }

        topo
    }

    /// Returns `true` if `service_name` is attached to any public network (e.g. `default`).
    pub fn is_service_public(&self, service_name: &str) -> bool {
        self.service_networks
            .get(service_name)
            .map(|nets| {
                nets.iter()
                    .any(|n| self.network_public.get(n).copied().unwrap_or(n == "default"))
            })
            .unwrap_or(false)
    }

    /// Resolves `target_host` as seen from `source_service`, strictly enforcing:
    /// 1. Network isolation: `source_service` can ONLY reach services sharing at least one network.
    /// 2. Precedence: networks listed FIRST on `source_service` (and in stack `networks:`) have
    ///    **least precedence** — later networks override earlier ones on hostname collisions!
    /// 3. Optional explicit network qualification: `<hostname>.<network>` resolves strictly within
    ///    `<network>` if `source_service` is attached to `<network>`.
    pub fn resolve_target(&self, source_service: &str, target_host: &str) -> Option<String> {
        let host = target_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let source_nets = self.service_networks.get(source_service)?;

        // 1. Check explicit `<hostname>.<network>` qualification first.
        if let Some((h, net)) = host.rsplit_once('.') {
            if source_nets.iter().any(|sn| sn.eq_ignore_ascii_case(net)) {
                if let Some(table) = self.network_hosts.get(net) {
                    if let Some(svc) = table.get(h) {
                        return Some(svc.clone());
                    }
                }
            }
        }

        // 2. Build resolution in precedence order (first network = least precedence,
        //    so iterate in reverse so the last network attached to `source_service` wins!).
        for net in source_nets.iter().rev() {
            if let Some(table) = self.network_hosts.get(net) {
                if let Some(svc) = table.get(&host) {
                    return Some(svc.clone());
                }
            }
        }

        None
    }

    /// Returns the complete effective hostname -> target service map visible to `source_service`
    /// after applying network precedence (first = least precedence).
    pub fn visible_hosts_for(&self, source_service: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let Some(source_nets) = self.service_networks.get(source_service) else {
            return out;
        };
        // Iterate from first (least precedence) to last (highest precedence) so later overwrites earlier.
        for net in source_nets {
            if let Some(table) = self.network_hosts.get(net) {
                for (h, svc) in table {
                    out.insert(h.clone(), svc.clone());
                    out.insert(format!("{h}.{net}"), svc.clone());
                }
            }
        }
        out
    }
}

impl SolidStackManifest {
    pub fn from_yaml_str(s: &str) -> Result<Self> {
        let manifest: Self =
            serde_yaml::from_str(s).context("failed to parse solid-stack.yml manifest")?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let raw = std::fs::read_to_string(p)
            .with_context(|| format!("failed to read '{}'", p.display()))?;
        let mut manifest = Self::from_yaml_str(&raw)?;
        if manifest.name.as_deref().map(str::trim).unwrap_or("").is_empty() {
            let inferred = p
                .parent()
                .and_then(|d| {
                    if d.as_os_str().is_empty() {
                        std::env::current_dir().ok()
                    } else {
                        d.canonicalize().ok().or_else(|| Some(d.to_path_buf()))
                    }
                })
                .and_then(|d| d.file_name().map(|n| n.to_string_lossy().to_string()))
                .unwrap_or_else(|| "solid-stack".to_string());
            manifest.name = Some(sanitize_slug(&inferred));
        }
        Ok(manifest)
    }

    /// Finds `solid-stack.yml` or `solid-stack.yaml` inside `dir` (or returns `dir` if it's already a file).
    pub fn find_in_path(path: impl AsRef<Path>) -> Option<PathBuf> {
        let p = path.as_ref();
        if p.is_file() {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml") {
                return Some(p.to_path_buf());
            }
            return None;
        }
        for name in STACK_FILENAMES {
            let cand = p.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    pub fn stack_name(&self) -> String {
        self.name
            .as_deref()
            .map(sanitize_slug)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "solid-stack".to_string())
    }

    /// Validates service names, hostnames, network names, and volume mounts.
    pub fn validate(&self) -> Result<()> {
        if self.services.is_empty() {
            bail!("solid-stack.yml must define at least one service under 'services:'");
        }
        let declared_nets: BTreeSet<&str> = self.networks.iter().map(|(n, _)| n.as_str()).collect();
        for (net_name, _) in &self.networks {
            validate_dns_label(net_name, "network")?;
        }
        for vol_name in self.volumes.keys() {
            validate_volume_name(vol_name)?;
        }
        for (svc_name, svc) in &self.services {
            validate_dns_label(svc_name, "service")?;
            if let Some(h) = &svc.hostname {
                validate_dns_label(h.trim(), "hostname")?;
            }
            for att in svc.effective_networks() {
                validate_dns_label(&att.name, "service network")?;
                // Allow implicit "default" even if not listed under top-level `networks:`.
                if att.name != "default" && !declared_nets.is_empty() && !declared_nets.contains(att.name.as_str()) {
                    bail!(
                        "service '{svc_name}' references undeclared network '{}' (declare it under top-level 'networks:')",
                        att.name
                    );
                }
                for alias in &att.aliases {
                    validate_dns_label(alias.trim(), "network alias")?;
                }
            }
            for vol in &svc.volumes {
                let target = vol.target.trim();
                if !target.starts_with('/') || target == "/" || target.contains("..") || target.contains('\0') {
                    bail!(
                        "service '{svc_name}' volume target '{}' must be a non-root absolute path without '..'",
                        vol.target
                    );
                }
                let is_bind = vol.source.starts_with('.') || vol.source.starts_with('/');
                if !is_bind && !self.volumes.contains_key(&vol.source) {
                    bail!(
                        "service '{svc_name}' mounts undeclared volume '{}' (declare it under top-level 'volumes:')",
                        vol.source
                    );
                }
            }

            // Validate `bind` and `ports`: public binds ONLY allow port 80 (which routes to a TLS bind),
            // and require the service to be on a public network (e.g. `default`).
            let is_svc_public = svc.effective_networks().iter().any(|att| {
                self.networks
                    .iter()
                    .find(|(n, _)| n == &att.name)
                    .map(|(n, cfg)| cfg.is_public(n))
                    .unwrap_or(att.name == "default")
            });
            let mut bind_specs = Vec::new();
            if let Some(b) = svc.bind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                bind_specs.push(b);
            }
            for p in &svc.ports {
                let t = p.trim();
                if !t.is_empty() {
                    bind_specs.push(t);
                }
            }
            for raw_bind in bind_specs {
                let parsed = parse_bind_spec(raw_bind).with_context(|| {
                    format!("invalid bind/port '{raw_bind}' on service '{svc_name}'")
                })?;
                if parsed.is_public() && !is_svc_public {
                    bail!(
                        "service '{svc_name}' declares public bind '{raw_bind}' but is not attached to the public 'default' network"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn topology(&self) -> StackVnetTopology {
        StackVnetTopology::from_manifest(self)
    }

    /// Resolves final environment variables for `service_name` relative to `base_dir` using
    /// the real process environment as fallback.
    pub fn resolve_service_env(
        &self,
        service_name: &str,
        base_dir: &Path,
    ) -> Result<BTreeMap<String, String>> {
        self.resolve_service_env_with_system(service_name, base_dir, |k| std::env::var(k).ok())
    }

    /// Resolves final environment variables for `service_name` with an injectable system env lookup.
    ///
    /// Precedence order:
    /// 1. Stack-level `env_files` in list order (first = least precedence).
    /// 2. Service-level `env_files` in list order (first = least precedence).
    /// 3. Stack-level `environment` (expands against `env_files` first, then system env).
    /// 4. Service-level `environment` (expands against `env_files`/earlier env first, then system env).
    pub fn resolve_service_env_with_system<F>(
        &self,
        service_name: &str,
        base_dir: &Path,
        system_env: F,
    ) -> Result<BTreeMap<String, String>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let svc = self
            .services
            .get(service_name)
            .ok_or_else(|| anyhow::anyhow!("unknown service '{service_name}'"))?;

        let mut env_from_files: BTreeMap<String, String> = BTreeMap::new();

        // 1 & 2. Load env_files in order (first has least precedence), strictly confined to base_dir.
        for rel in self
            .env_files
            .as_slice()
            .iter()
            .chain(svc.env_files.as_slice().iter())
        {
            let full = crate::packer::resolve_confined_path(base_dir, rel).with_context(|| {
                format!(
                    "env_file '{rel}' for service '{service_name}' escapes stack directory '{}'",
                    base_dir.display()
                )
            })?;
            let raw = std::fs::read_to_string(&full).with_context(|| {
                format!(
                    "failed to read env_file '{}' for service '{service_name}'",
                    full.display()
                )
            })?;
            parse_dotenv_into(&raw, &mut env_from_files, &system_env)
                .with_context(|| format!("failed to parse env_file '{}'", full.display()))?;
        }

        // 3 & 4. Apply expandable `environment` sections (stack-level then service-level).
        // Expands against `env_files` FIRST, and then system env vars!
        let mut final_env = env_from_files.clone();
        for entry in self
            .environment
            .entries()
            .iter()
            .chain(svc.environment.entries().iter())
        {
            let key = entry.key.trim();
            if key.is_empty() {
                continue;
            }
            match &entry.value {
                Some(raw_val) => {
                    let expanded = expand_env_value(raw_val, |var| {
                        env_from_files
                            .get(var)
                            .cloned()
                            .or_else(|| final_env.get(var).cloned())
                            .or_else(|| system_env(var))
                    })?;
                    final_env.insert(key.to_string(), expanded);
                }
                None => {
                    // Bare `KEY` entry: pull from env_files first, then system env.
                    if let Some(val) = env_from_files
                        .get(key)
                        .cloned()
                        .or_else(|| system_env(key))
                    {
                        final_env.insert(key.to_string(), val);
                    }
                }
            }
        }

        Ok(final_env)
    }
}

/// Parses a commentable, expandable `.env` string into `accum` (overriding existing keys).
///
/// Variable expansion inside double-quoted or unquoted values resolves against `accum`
/// (entries loaded so far from earlier lines/files) FIRST, then `system_env`.
pub fn parse_dotenv_into<F>(
    content: &str,
    accum: &mut BTreeMap<String, String>,
    system_env: &F,
) -> Result<()>
where
    F: Fn(&str) -> Option<String>,
{
    for (line_idx, raw_line) in content.lines().enumerate() {
        let line_no = line_idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_val)) = body.split_once('=') else {
            bail!("invalid .env syntax at line {line_no}: missing '='");
        };
        let key = raw_key.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            || key.chars().next().unwrap().is_ascii_digit()
        {
            bail!("invalid .env key '{key}' at line {line_no}");
        }
        let val_trimmed = raw_val.trim_start();
        let value = if let Some(rest) = val_trimmed.strip_prefix('\'') {
            // Single-quoted: literal (no variable expansion).
            let end = rest
                .find('\'')
                .ok_or_else(|| anyhow::anyhow!("unterminated single quote at line {line_no}"))?;
            rest[..end].to_string()
        } else if let Some(rest) = val_trimmed.strip_prefix('"') {
            // Double-quoted: unescape + expand.
            let unescaped = parse_double_quoted(rest, line_no)?;
            expand_env_value(&unescaped, |var| {
                accum.get(var).cloned().or_else(|| system_env(var))
            })?
        } else {
            // Unquoted: strip trailing inline `# comment` (preceded by whitespace), trim, expand.
            let cleaned = strip_inline_comment(val_trimmed).trim_end();
            expand_env_value(cleaned, |var| {
                accum.get(var).cloned().or_else(|| system_env(var))
            })?
        };
        accum.insert(key.to_string(), value);
    }
    Ok(())
}

/// Convenience wrapper parsing a `.env` file string into a fresh `BTreeMap`.
pub fn parse_dotenv_str<F>(content: &str, system_env: F) -> Result<BTreeMap<String, String>>
where
    F: Fn(&str) -> Option<String>,
{
    let mut map = BTreeMap::new();
    parse_dotenv_into(content, &mut map, &system_env)?;
    Ok(map)
}

fn parse_double_quoted(rest: &str, line_no: usize) -> Result<String> {
    let mut out = String::new();
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Ok(out),
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('$') => {
                    // Preserve escaped dollar for expand_env_value to decode as literal `$`.
                    out.push_str("$$");
                }
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => bail!("unterminated escape sequence at line {line_no}"),
            },
            other => out.push(other),
        }
    }
    bail!("unterminated double quote at line {line_no}")
}

fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &s[..i];
        }
    }
    s
}

/// Hard upper bound on expanded environment variable string size (64 KiB, `SOLID-017`).
pub const MAX_ENV_EXPANSION_BYTES: usize = 64 * 1024;

/// Expands `$VAR`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, `${VAR:+alt}`, `${VAR:?err}`,
/// and `$$` / `\$` escapes using `lookup`, strictly bounded to `MAX_ENV_EXPANSION_BYTES`.
pub fn expand_env_value<F>(input: &str, lookup: F) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut remaining = MAX_ENV_EXPANSION_BYTES;
    expand_env_value_inner(input, &lookup, 0, &mut remaining)
}

fn push_bounded(out: &mut String, s: &str, remaining: &mut usize) -> Result<()> {
    if s.len() > *remaining || out.len().saturating_add(s.len()) > MAX_ENV_EXPANSION_BYTES {
        bail!(
            "environment variable expansion exceeded maximum output size ({MAX_ENV_EXPANSION_BYTES} bytes)"
        );
    }
    *remaining -= s.len();
    out.push_str(s);
    Ok(())
}

fn push_char_bounded(out: &mut String, c: char, remaining: &mut usize) -> Result<()> {
    let n = c.len_utf8();
    if n > *remaining || out.len().saturating_add(n) > MAX_ENV_EXPANSION_BYTES {
        bail!(
            "environment variable expansion exceeded maximum output size ({MAX_ENV_EXPANSION_BYTES} bytes)"
        );
    }
    *remaining -= n;
    out.push(c);
    Ok(())
}

fn expand_env_value_inner<F>(
    input: &str,
    lookup: &F,
    depth: usize,
    remaining: &mut usize,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    if depth > 16 {
        bail!("environment variable expansion exceeded maximum nesting depth");
    }
    if input.len() > MAX_ENV_EXPANSION_BYTES {
        bail!(
            "environment variable input exceeded maximum expansion size ({MAX_ENV_EXPANSION_BYTES} bytes)"
        );
    }
    let mut out = String::with_capacity(input.len().min(MAX_ENV_EXPANSION_BYTES));
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() && chars[i + 1] == '$' {
            push_char_bounded(&mut out, '$', remaining)?;
            i += 2;
            continue;
        }
        if chars[i] != '$' {
            push_char_bounded(&mut out, chars[i], remaining)?;
            i += 1;
            continue;
        }
        if i + 1 >= chars.len() {
            push_char_bounded(&mut out, '$', remaining)?;
            break;
        }
        match chars[i + 1] {
            '$' => {
                push_char_bounded(&mut out, '$', remaining)?;
                i += 2;
            }
            '{' => {
                // Find matching '}' supporting nested `${...}`.
                let start = i + 2;
                let mut pos = start;
                let mut brace_depth = 1usize;
                while pos < chars.len() && brace_depth > 0 {
                    if chars[pos] == '$' && pos + 1 < chars.len() && chars[pos + 1] == '{' {
                        brace_depth += 1;
                        pos += 2;
                        continue;
                    }
                    if chars[pos] == '}' {
                        brace_depth -= 1;
                        if brace_depth == 0 {
                            break;
                        }
                    }
                    pos += 1;
                }
                if brace_depth != 0 {
                    bail!("unterminated '${{' expression in '{input}'");
                }
                let expr: String = chars[start..pos].iter().collect();
                let resolved = eval_braced_expr(&expr, lookup, depth + 1, remaining)?;
                if out.len().saturating_add(resolved.len()) > MAX_ENV_EXPANSION_BYTES {
                    bail!(
                        "environment variable expansion exceeded maximum output size ({MAX_ENV_EXPANSION_BYTES} bytes)"
                    );
                }
                out.push_str(&resolved);
                i = pos + 1;
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i + 1;
                let mut end = start + 1;
                while end < chars.len() && (chars[end].is_ascii_alphanumeric() || chars[end] == '_')
                {
                    end += 1;
                }
                let var_name: String = chars[start..end].iter().collect();
                if let Some(val) = lookup(&var_name) {
                    push_bounded(&mut out, &val, remaining)?;
                }
                i = end;
            }
            _ => {
                push_char_bounded(&mut out, '$', remaining)?;
                i += 1;
            }
        }
    }

    Ok(out)
}

fn eval_braced_expr<F>(
    expr: &str,
    lookup: &F,
    depth: usize,
    remaining: &mut usize,
) -> Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    // Parse NAME[op ARG] where op is one of :-, -, :+, +, :?, ?
    let name_end = expr
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(expr.len());
    let name = &expr[..name_end];
    if name.is_empty() {
        bail!("empty variable name in '${{{expr}}}'");
    }
    let rest = &expr[name_end..];
    let val = lookup(name);

    let charge_direct = |s: String, rem: &mut usize| -> Result<String> {
        if s.len() > *rem {
            bail!(
                "environment variable expansion exceeded maximum output size ({MAX_ENV_EXPANSION_BYTES} bytes)"
            );
        }
        *rem -= s.len();
        Ok(s)
    };

    if rest.is_empty() {
        return charge_direct(val.unwrap_or_default(), remaining);
    }
    if let Some(arg) = rest.strip_prefix(":-") {
        return match val {
            Some(v) if !v.is_empty() => charge_direct(v, remaining),
            _ => expand_env_value_inner(arg, lookup, depth, remaining),
        };
    }
    if let Some(arg) = rest.strip_prefix('-') {
        return match val {
            Some(v) => charge_direct(v, remaining),
            None => expand_env_value_inner(arg, lookup, depth, remaining),
        };
    }
    if let Some(arg) = rest.strip_prefix(":+") {
        return match val {
            Some(v) if !v.is_empty() => expand_env_value_inner(arg, lookup, depth, remaining),
            _ => Ok(String::new()),
        };
    }
    if let Some(arg) = rest.strip_prefix('+') {
        return match val {
            Some(_) => expand_env_value_inner(arg, lookup, depth, remaining),
            None => Ok(String::new()),
        };
    }
    if let Some(arg) = rest.strip_prefix(":?") {
        return match val {
            Some(v) if !v.is_empty() => charge_direct(v, remaining),
            _ => {
                let msg = if arg.is_empty() {
                    format!("required env var '{name}' is unset or empty")
                } else {
                    format!("{name}: {arg}")
                };
                bail!("{msg}")
            }
        };
    }
    if let Some(arg) = rest.strip_prefix('?') {
        return match val {
            Some(v) => charge_direct(v, remaining),
            None => {
                let msg = if arg.is_empty() {
                    format!("required env var '{name}' is unset")
                } else {
                    format!("{name}: {arg}")
                };
                bail!("{msg}")
            }
        };
    }

    bail!("unsupported expansion syntax '${{{expr}}}'")
}

fn validate_dns_label(raw: &str, kind: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 63
        || s.starts_with('-')
        || s.ends_with('-')
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        bail!("invalid {kind} name '{raw}' (must be 1..63 ASCII letters, digits, '-', or '_')");
    }
    Ok(())
}

fn validate_volume_name(raw: &str) -> Result<()> {
    let s = raw.trim();
    if s.is_empty()
        || s.len() > 64
        || s.contains('/')
        || s.contains("..")
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        bail!("invalid volume name '{raw}'");
    }
    Ok(())
}

pub fn sanitize_slug(raw: &str) -> String {
    let s: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect();
    s.trim_matches('-').to_string()
}

/// Builds a map of `(service_name -> effective_env)` for all services in a stack manifest.
pub fn resolve_all_service_envs(
    manifest: &SolidStackManifest,
    base_dir: &Path,
) -> Result<HashMap<String, BTreeMap<String, String>>> {
    let mut out = HashMap::new();
    for svc_name in manifest.services.keys() {
        out.insert(
            svc_name.clone(),
            manifest.resolve_service_env(svc_name, base_dir)?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_stack_yaml_networks_precedence_and_isolation() {
        let yaml = r#"
name: demo-stack
networks:
  net_low: {}
  net_high: {}
  default: {}
volumes:
  uploads: {}
  shared: {}
services:
  web:
    solid: ./web.solid
    networks:
      - default
      - net_low
      - net_high
    volumes:
      - uploads:/uploads
      - shared:/config:ro
  api_old:
    solid: ./api1.solid
    hostname: api
    networks:
      - net_low
  api_new:
    solid: ./api2.solid
    hostname: api
    networks:
      - net_high
  isolated:
    solid: ./worker.solid
    networks:
      - net_low
"#;
        let m = SolidStackManifest::from_yaml_str(yaml).unwrap();
        let topo = m.topology();

        // `default` is public; other networks are internal.
        assert!(topo.is_service_public("web"));
        assert!(!topo.is_service_public("api_old"));
        assert!(!topo.is_service_public("api_new"));
        assert!(!topo.is_service_public("isolated"));

        // First network has LEAST precedence -> `net_high` (listed after `net_low`) wins for `api`!
        assert_eq!(topo.resolve_target("web", "api").as_deref(), Some("api_new"));
        // Explicit network qualification still reaches `api.net_low`.
        assert_eq!(
            topo.resolve_target("web", "api.net_low").as_deref(),
            Some("api_old")
        );
        // `isolated` is ONLY on `net_low`, so it sees `api_old` and cannot reach `api_new`!
        assert_eq!(
            topo.resolve_target("isolated", "api").as_deref(),
            Some("api_old")
        );
        assert_eq!(topo.resolve_target("isolated", "api.net_high"), None);

        // Volumes parsed with ro flag
        let web_vols = &m.services["web"].volumes;
        assert_eq!(web_vols.len(), 2);
        assert_eq!(web_vols[0].source, "uploads");
        assert_eq!(web_vols[0].target, "/uploads");
        assert!(!web_vols[0].read_only);
        assert_eq!(web_vols[1].source, "shared");
        assert_eq!(web_vols[1].target, "/config");
        assert!(web_vols[1].read_only);
    }

    #[test]
    fn resolves_env_files_precedence_and_environment_expansion() {
        let tmp = std::env::temp_dir().join(format!(
            "solid_stack_env_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        std::fs::write(
            tmp.join("base.env"),
            r#"
# Base config comment
HOST=base.local # inline comment
PORT=8000
SHARED=from_base
ONLY_SYS_FALLBACK=${SYS_ONLY}
SINGLE='literal $HOST # not a comment'
"#,
        )
        .unwrap();
        std::fs::write(
            tmp.join("override.env"),
            r#"
export HOST="override.local"
URL="http://${HOST}:${PORT}"
SHARED=from_override
"#,
        )
        .unwrap();

        let yaml = r#"
name: env-test
services:
  app:
    solid: ./app.solid
    env_files:
      - base.env
      - override.env
    environment:
      # Expands against env_files FIRST (SHARED=from_override wins over sys SHARED=from_sys),
      # then system env (SYS_ONLY=sys_val)!
      COMBINED: "${SHARED}|${SYS_ONLY}|${MISSING:-fallback}"
      SHARED: "from_environment"
"#;
        let m = SolidStackManifest::from_yaml_str(yaml).unwrap();
        let sys = HashMap::from([
            ("SHARED".to_string(), "from_sys".to_string()),
            ("SYS_ONLY".to_string(), "sys_val".to_string()),
        ]);
        let env = m
            .resolve_service_env_with_system("app", &tmp, |k| sys.get(k).cloned())
            .unwrap();

        assert_eq!(env.get("HOST").map(String::as_str), Some("override.local"));
        assert_eq!(
            env.get("URL").map(String::as_str),
            Some("http://override.local:8000")
        );
        assert_eq!(
            env.get("SINGLE").map(String::as_str),
            Some("literal $HOST # not a comment")
        );
        assert_eq!(
            env.get("ONLY_SYS_FALLBACK").map(String::as_str),
            Some("sys_val")
        );
        // `environment` expanded `SHARED` against `env_files` FIRST ("from_override"), then system env ("sys_val")!
        assert_eq!(
            env.get("COMBINED").map(String::as_str),
            Some("from_override|sys_val|fallback")
        );
        // `environment` overrides `env_files`!
        assert_eq!(
            env.get("SHARED").map(String::as_str),
            Some("from_environment")
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn public_bind_only_allows_port_80_routing_to_tls() {
        // Public port 80 variants succeed and report `routes_to_tls() == true`.
        for ok in ["80", ":80", "0.0.0.0:80", "[::]:80", "80:8080", "0.0.0.0:80:3000"] {
            let p = parse_bind_spec(ok).unwrap_or_else(|e| panic!("expected '{ok}' to succeed: {e}"));
            assert!(p.is_public());
            assert_eq!(p.external_port, 80);
            assert!(p.routes_to_tls());
        }

        // Non-80 public binds MUST be rejected!
        for bad in ["8080", ":3000", "443", "0.0.0.0:8080", "[::]:443", "8080:80", "192.168.1.5:8080"] {
            assert!(
                parse_bind_spec(bad).is_err(),
                "expected non-80 public bind '{bad}' to be rejected"
            );
        }

        // Loopback binds allow arbitrary dev ports locally.
        for local in ["127.0.0.1:8080", "[::1]:3000", "localhost:9000"] {
            let p = parse_bind_spec(local).unwrap();
            assert!(p.is_loopback);
            assert!(!p.is_public());
        }

        // SocketAddr validator enforces the exact same rule.
        assert!(validate_bind_socket_addr("0.0.0.0:80".parse().unwrap()).is_ok());
        assert!(validate_bind_socket_addr("[::]:80".parse().unwrap()).is_ok());
        assert!(validate_bind_socket_addr("0.0.0.0:8080".parse().unwrap()).is_err());
        assert!(validate_bind_socket_addr("0.0.0.0:443".parse().unwrap()).is_err());
        assert!(validate_bind_socket_addr("127.0.0.1:8080".parse().unwrap()).is_ok());

        // Stack manifest rejects non-80 public bind and rejects public bind on internal-only service.
        let bad_port_yaml = r#"
name: bad-port
services:
  web:
    solid: ./web.solid
    bind: "0.0.0.0:8080"
"#;
        assert!(SolidStackManifest::from_yaml_str(bad_port_yaml).is_err());

        let internal_public_bind_yaml = r#"
name: bad-internal
networks:
  backend: {}
services:
  api:
    solid: ./api.solid
    networks: [backend]
    bind: "80"
"#;
        assert!(SolidStackManifest::from_yaml_str(internal_public_bind_yaml).is_err());

        let good_yaml = r#"
name: good-bind
services:
  web:
    solid: ./web.solid
    bind: "0.0.0.0:80"
"#;
        assert!(SolidStackManifest::from_yaml_str(good_yaml).is_ok());
    }

    #[test]
    fn solid_017_expand_env_value_rejects_expansion_over_64kib() {
        // 1. Direct repeated expansion exceeding 64 KiB must fail cleanly.
        let chunk = "A".repeat(8 * 1024);
        let bomb = "$X$X$X$X$X$X$X$X$X"; // 9 * 8 KiB = 72 KiB > 64 KiB
        assert!(
            expand_env_value(bomb, |k| (k == "X").then(|| chunk.clone())).is_err(),
            "env expansion exceeding 64 KiB must be rejected"
        );

        // 2. Exponential chain inside .env file (L0 -> L1 -> ... -> L12) must fail before OOM!
        let mut dotenv = String::from("L0=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n");
        for i in 1..=12 {
            dotenv.push_str(&format!("L{i}=${{L{prev}}}${{L{prev}}}\n", prev = i - 1));
        }
        assert!(
            parse_dotenv_str(&dotenv, |_| None).is_err(),
            "exponential .env expansion bomb must be rejected at 64 KiB cap"
        );

        // 3. Valid <= 64 KiB expansion still succeeds.
        let ok = expand_env_value("$X$X", |k| (k == "X").then(|| "hello".to_string())).unwrap();
        assert_eq!(ok, "hellohello");
    }
}
