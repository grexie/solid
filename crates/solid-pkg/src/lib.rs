//! Solid artifact format (`.solid`), WAT/Wasm component builder, `solid.toml` manifest,
//! Ed25519 signing, and stub + trailer self-packaging toolchain (`solid pkg`).

pub mod envelope;
pub mod loader;
pub mod manifest;
pub mod packer;

pub use envelope::{ensure_component, parse_wat_or_wasm, SolidArtifact, SolidMetadata, SOLID_MAGIC};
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
    package_executable, PackageFooter, PackedBundle, PackedMount, ARCHIVE_MAGIC, FOOTER_MAGIC,
    FOOTER_SIZE,
};
