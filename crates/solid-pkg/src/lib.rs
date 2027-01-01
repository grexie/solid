//! Solid artifact format (`.solid`), WAT/Wasm component builder, `solid.toml` manifest,
//! Ed25519 signing, composable signed platform runtime plugins, and offline native packaging (`solid pkg`).

pub mod capabilities;
pub mod envelope;
pub mod loader;
pub mod manifest;
pub mod packer;
pub mod platform_plugin;
pub mod stack;

pub use capabilities::{
    analyze_package_capabilities, inspect_component_capabilities, parse_capabilities_flag,
    tier_name, topological_order, transitive_closure, AttributionSource, Capability,
    CapabilityAnalysis, CapabilityAttribution, UnsupportedImport,
};
pub use envelope::{
    ensure_component, parse_wat_or_wasm, PluginManifestMeta, RuntimeStubRef, SolidArtifact,
    SolidMetadata, RUNTIME_STUB_MAGIC, SOLID_MAGIC,
};
pub use loader::{
    EmbeddedVfsExposure, ExecuteSolidOptions, LoadedSolid, SolidInspection, SolidLoaderExtension,
    VfsMountInfo, WitExecuteSolidOptions,
};
pub use manifest::{
    derive_mldsa65_public_key, format_ed25519_public_key, format_mldsa65_public_key,
    parse_ed25519_public_key, parse_ed25519_signing_key, parse_mldsa65_public_key,
    parse_mldsa65_signing_seed, sign_mldsa65, verify_mldsa65, AppMode, AppSection, EmbedMount,
    EmbedSection, MeteringSection, PackageBuildMeta, PlaygroundSection, S3MountConfig,
    SigningSection, SolidManifest, StorageSection, SOLID_PQ_SIG_CONTEXT,
};
pub use packer::{
    bundle_solids, is_solid_bundle, load_embedded_bundle, load_solid_bundle_bytes, package_bundle,
    package_bundle_in_memory, package_bundle_with_mounts, package_bundle_with_pq,
    package_executable, package_executable_for_target, package_executable_from_solid,
    package_executable_from_solid_for_target, package_executable_with_pq,
    package_native_composed, package_native_with_stub, prepare_package_inputs,
    resolve_confined_path, PackageFooter, PackedBundle, PackedMount, PreparedPackageInputs,
    ARCHIVE_MAGIC, FOOTER_MAGIC, FOOTER_SIZE, PQ_TRAILER_MAGIC, SIG_FLAG_ED25519,
    SIG_FLAG_MLDSA65,
};
pub use platform_plugin::{
    atomic_install_executable, encode_bare_metal_footer, encode_signed_platform_plugin,
    find_macho_solid_pkg_section, inspect_override_stub, is_platform_plugin_file,
    link_composed_executable, read_bare_metal_footer, read_platform_plugin_header,
    release_verifying_key, resolve_lld_binary, synthesize_app_glue_object, BareMetalMetadata,
    NativeTarget, PlatformPluginBuildInput, PlatformPluginHeader, PlatformRuntimeManifest,
    SignedBlobEntry, VerifiedPlatformPlugin, BARE_METAL_META_MAGIC, PLATFORM_PLUGIN_MAGIC,
    SOLID_RELEASE_PUBKEY_HEX, STUB_CAPS_MARKER_PREFIX,
};
pub use stack::{
    expand_env_value, parse_bind_spec, parse_dotenv_into, parse_dotenv_str,
    parse_volume_short_spec, resolve_all_service_envs, sanitize_slug, validate_bind_socket_addr,
    EnvFilesSpec, EnvSpecEntry, EnvironmentSpec, ParsedBindSpec, ServiceNetworkAttachment,
    ServiceVolumeMount, SolidStackManifest, StackNetworkConfig, StackServiceSpec,
    StackVnetTopology, StackVolumeConfig, MAX_ENV_EXPANSION_BYTES, STACK_FILENAMES,
};
