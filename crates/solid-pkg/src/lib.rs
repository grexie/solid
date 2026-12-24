//! Solid artifact format (`.solid`), WAT/Wasm component builder, `solid.toml` manifest,
//! Ed25519 signing, and stub + trailer self-packaging toolchain (`solid pkg`).

pub mod envelope;
pub mod loader;
pub mod manifest;
pub mod packer;
pub mod stack;

pub use envelope::{
    ensure_component, parse_wat_or_wasm, PluginManifestMeta, RuntimeStubRef, SolidArtifact,
    SolidMetadata, RUNTIME_STUB_MAGIC, SOLID_MAGIC,
};
pub use loader::{
    EmbeddedVfsExposure, ExecuteSolidOptions, LoadedSolid, SolidInspection, SolidLoaderExtension,
    VfsMountInfo, WitExecuteSolidOptions,
};
pub use manifest::{
    format_ed25519_public_key, parse_ed25519_public_key, parse_ed25519_signing_key, AppMode,
    AppSection, EmbedMount, EmbedSection, MeteringSection, PlaygroundSection, SigningSection,
    SolidManifest,
};
pub use packer::{
    bundle_solids, is_solid_bundle, load_embedded_bundle, load_solid_bundle_bytes, package_bundle,
    package_bundle_in_memory, package_bundle_with_mounts, package_executable,
    resolve_confined_path, PackageFooter, PackedBundle, PackedMount, ARCHIVE_MAGIC, FOOTER_MAGIC,
    FOOTER_SIZE,
};
pub use stack::{
    expand_env_value, parse_bind_spec, parse_dotenv_into, parse_dotenv_str,
    parse_volume_short_spec, resolve_all_service_envs, sanitize_slug, validate_bind_socket_addr,
    EnvFilesSpec, EnvSpecEntry, EnvironmentSpec, ParsedBindSpec, ServiceNetworkAttachment,
    ServiceVolumeMount, SolidStackManifest, StackNetworkConfig, StackServiceSpec,
    StackVnetTopology, StackVolumeConfig, STACK_FILENAMES,
};
