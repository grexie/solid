//! Explicit plugin installation (`solid plugins install [--from <path>] <plugin...>`)
//! locked strictly to the running CLI's own release version (`env!("CARGO_PKG_VERSION")`),
//! with fail-closed Ed25519 signature verification over `SHA256SUMS-<ver>.txt.sig`,
//! Tar-Slip-safe in-memory archive extraction, and atomic installation.
//!
//! NOTE: This module is ONLY invoked when the user explicitly runs `solid plugins install`.
//! `solid pkg` NEVER calls this module and NEVER accesses the network.

use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use solid_pkg::{release_verifying_key, NativeTarget, VerifiedPlatformPlugin};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use subtle::ConstantTimeEq;

const MAX_ARCHIVE_BYTES: usize = 512 * 1024 * 1024;
const MAX_EXTRACTED_PLUGIN_BYTES: usize = 512 * 1024 * 1024;

/// Resolves the directory where `solid plugins install` installs `.solid-plugin` files.
pub fn resolve_install_dir() -> PathBuf {
    if let Ok(custom) = std::env::var("SOLID_PLUGIN_DIR") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("SOLID_HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".solid");
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        let resolved = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(parent) = resolved.parent() {
            return parent.to_path_buf();
        }
    }
    PathBuf::from(".solid")
}

/// Validates `SOLID_BASE_URL` before passing it to `curl`, preventing option injection,
/// non-HTTP(S) schemes, control characters, whitespace, and invalid authorities (`SOLID-017`).
pub fn validate_download_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("SOLID_BASE_URL must not be empty");
    }
    if trimmed.starts_with('-') {
        bail!("SOLID_BASE_URL must not start with '-'");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("SOLID_BASE_URL must not contain control characters or whitespace");
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        bail!("SOLID_BASE_URL must use https:// or http:// scheme");
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("SOLID_BASE_URL has invalid host/authority");
    }
    Ok(trimmed.to_string())
}

/// Verifies `SHA256SUMS-<ver>.txt` against its detached Ed25519 signature (`SHA256SUMS-<ver>.txt.sig`)
/// using strict verification (`verify_strict`), and parses `<sha256>  <filename>` entries.
pub fn verify_and_parse_signed_checksums(
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    verifying_key: &VerifyingKey,
) -> Result<BTreeMap<String, String>> {
    let sig_arr: [u8; 64] = if sig_bytes.len() == 64 {
        sig_bytes.try_into().unwrap()
    } else {
        let s = std::str::from_utf8(sig_bytes)
            .context("checksum signature must be 64 raw bytes or 128 hex chars")?
            .trim();
        let decoded = hex::decode(s).context("invalid hex in checksum signature")?;
        decoded
            .try_into()
            .map_err(|_| anyhow::anyhow!("Ed25519 checksum signature must be 64 bytes"))?
    };
    let sig = Signature::from_bytes(&sig_arr);
    verifying_key
        .verify_strict(sums_bytes, &sig)
        .context("Ed25519 signature verification failed for SHA256SUMS file")?;

    let text = std::str::from_utf8(sums_bytes).context("SHA256SUMS is not valid UTF-8")?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(fname) = parts.next() else {
            continue;
        };
        let clean_name = fname.trim_start_matches('*').trim_start_matches("./");
        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            map.insert(clean_name.to_string(), hash.to_ascii_lowercase());
        }
    }
    if map.is_empty() {
        bail!("verified SHA256SUMS file contained zero checksum entries");
    }
    Ok(map)
}

/// Verifies `data` against an expected 64-char hex SHA-256 digest in constant time.
pub fn verify_sha256_const_time(data: &[u8], expected_hex: &str, label: &str) -> Result<()> {
    let cleaned = expected_hex
        .trim()
        .strip_prefix("sha256:")
        .unwrap_or(expected_hex.trim());
    let expected = hex::decode(cleaned)
        .with_context(|| format!("invalid hex SHA-256 for {label}: '{expected_hex}'"))?;
    if expected.len() != 32 {
        bail!("expected 32-byte SHA-256 for {label}");
    }
    let actual: [u8; 32] = Sha256::digest(data).into();
    if !bool::from(actual.ct_eq(expected.as_slice())) {
        bail!(
            "SHA-256 mismatch for {label}: expected {cleaned}, got {}",
            hex::encode(actual)
        );
    }
    Ok(())
}

/// Safely extracts a single matching `.solid-plugin` file into memory from a `.tar.gz` archive,
/// rejecting Tar-Slip (`..`), absolute paths, symlinks, hardlinks, device nodes, and size bombs.
pub fn extract_file_from_targz_safe(
    tgz_bytes: &[u8],
    candidate_names: &[&str],
    max_file_bytes: usize,
) -> Result<Vec<u8>> {
    let gz = flate2::read::GzDecoder::new(std::io::Cursor::new(tgz_bytes));
    let limited = gz.take((MAX_ARCHIVE_BYTES + 1) as u64);
    let mut archive = tar::Archive::new(limited);
    let entries = archive
        .entries()
        .context("failed to parse plugin .tar.gz archive")?;

    let mut found: Option<Vec<u8>> = None;
    for entry_res in entries {
        let mut entry = entry_res.context("corrupt entry in plugin archive")?;
        let entry_type = entry.header().entry_type();
        if !(entry_type.is_file() || entry_type.is_dir()) {
            bail!(
                "plugin archive contains disallowed non-regular entry type ({entry_type:?})"
            );
        }

        let path = entry
            .path()
            .context("invalid path in plugin archive")?
            .into_owned();
        let path_str = path.to_string_lossy();
        if path_str.contains('\0') || path_str.contains('\\') {
            bail!("plugin archive entry contains invalid characters: '{path_str}'");
        }
        let mut clean_components: Vec<String> = Vec::new();
        for comp in path.components() {
            match comp {
                Component::Normal(s) => clean_components.push(s.to_string_lossy().into_owned()),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    bail!(
                        "plugin archive entry escapes extraction root (Tar-Slip blocked): '{path_str}'"
                    );
                }
            }
        }

        if !entry_type.is_file() || clean_components.is_empty() {
            continue;
        }
        let file_name = clean_components.last().map(String::as_str).unwrap_or("");
        if found.is_none()
            && clean_components.len() <= 2
            && candidate_names.contains(&file_name)
        {
            let size = entry
                .header()
                .size()
                .context("failed to read tar entry size")?;
            if size as usize > max_file_bytes {
                bail!(
                    "plugin '{file_name}' size {size} exceeds limit ({max_file_bytes} bytes)"
                );
            }
            let mut buf = Vec::with_capacity((size as usize).min(4 * 1024 * 1024));
            (&mut entry)
                .take((max_file_bytes + 1) as u64)
                .read_to_end(&mut buf)
                .context("failed to read plugin bytes from archive")?;
            if buf.len() > max_file_bytes {
                bail!(
                    "plugin '{file_name}' decompressed size exceeds limit ({max_file_bytes} bytes)"
                );
            }
            found = Some(buf);
        }
    }

    found.ok_or_else(|| {
        anyhow::anyhow!(
            "plugin archive did not contain any expected file {:?}",
            candidate_names
        )
    })
}

fn atomic_write_plugin(dest: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd)
        .map_err(|e| anyhow::anyhow!("OS CSPRNG unavailable: {e}"))?;
    let staged = parent.join(format!(
        ".solid-plugin-install-{}-{}.tmp",
        std::process::id(),
        hex::encode(rnd)
    ));
    let res = (|| -> Result<()> {
        fs::write(&staged, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&staged)?.permissions();
            perms.set_mode(0o644);
            fs::set_permissions(&staged, perms)?;
        }
        fs::rename(&staged, dest)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&staged);
    }
    res
}

fn curl_download_to_vec(url: &str, require_tls: bool) -> Result<Vec<u8>> {
    let mut cmd = Command::new("curl");
    if require_tls {
        cmd.args(["--proto", "=https", "--tlsv1.2"]);
    }
    let out = cmd
        .args(["-fsSL", "--", url])
        .output()
        .with_context(|| format!("failed to invoke curl to fetch '{url}'"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!(
            "failed to download '{url}' ({}): {}",
            out.status,
            stderr.trim()
        );
    }
    Ok(out.stdout)
}

#[derive(Debug, Clone)]
enum InstallTargetSpec {
    PlatformRuntime(NativeTarget),
    LanguageOrPages(String),
}

fn parse_install_specs(raw_names: &[String]) -> Result<Vec<InstallTargetSpec>> {
    let mut specs = Vec::new();
    for raw in raw_names {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.eq_ignore_ascii_case("all-targets") || tok.eq_ignore_ascii_case("pkg-all") {
            for t in NativeTarget::ALL {
                specs.push(InstallTargetSpec::PlatformRuntime(*t));
            }
            continue;
        }
        let cleaned = tok.strip_suffix(".solid-plugin").unwrap_or(tok);
        if let Some(rest) = cleaned.strip_prefix("pkg-") {
            specs.push(InstallTargetSpec::PlatformRuntime(NativeTarget::parse(rest)?));
            continue;
        }
        if let Ok(t) = NativeTarget::parse(cleaned) {
            specs.push(InstallTargetSpec::PlatformRuntime(t));
            continue;
        }
        specs.push(InstallTargetSpec::LanguageOrPages(
            cleaned.to_ascii_lowercase(),
        ));
    }
    if specs.is_empty() {
        bail!(
            "specify one or more plugins to install, e.g.:\n  \
             solid plugins install pkg-windows-arm64\n  \
             solid plugins install --from ./release-dir pkg-linux-arm64"
        );
    }
    Ok(specs)
}

/// Runs `solid plugins install [--from <dir>] <plugin...>` locked strictly to the CLI's
/// own version (`env!("CARGO_PKG_VERSION")`), never consulting `latest.json`.
pub fn cmd_plugins_install(from_dir: Option<PathBuf>, plugin_names: Vec<String>) -> Result<()> {
    let cli_version = env!("CARGO_PKG_VERSION");
    let specs = parse_install_specs(&plugin_names)?;
    let install_dir = resolve_install_dir();
    fs::create_dir_all(&install_dir).with_context(|| {
        format!(
            "failed to create plugin install directory '{}'",
            install_dir.display()
        )
    })?;
    let vk = release_verifying_key();

    if let Some(from) = from_dir {
        // Offline local directory (or single file) installation — ZERO network access!
        let optional_sums = if from.is_dir() {
            let sums_path = from.join(format!("SHA256SUMS-{cli_version}.txt"));
            let sig_path = from.join(format!("SHA256SUMS-{cli_version}.txt.sig"));
            if sums_path.is_file() {
                if !sig_path.is_file() {
                    bail!(
                        "found '{}' without signature '{}' (refusing unverified checksums)",
                        sums_path.display(),
                        sig_path.display()
                    );
                }
                let sums_bytes = fs::read(&sums_path)?;
                let sig_bytes = fs::read(&sig_path)?;
                Some(verify_and_parse_signed_checksums(&sums_bytes, &sig_bytes, &vk)?)
            } else {
                None
            }
        } else {
            None
        };

        for spec in specs {
            match spec {
                InstallTargetSpec::PlatformRuntime(target) => {
                    let slug = target.slug();
                    let plugin_fname = format!("pkg-{slug}.solid-plugin");
                    let tgz_fname = format!("solid-pkg-{slug}-{cli_version}.tar.gz");
                    let plugin_bytes = if from.is_file() {
                        let raw = fs::read(&from)?;
                        if from
                            .file_name()
                            .and_then(|s| s.to_str())
                            .map(|s| s.ends_with(".tar.gz"))
                            .unwrap_or(false)
                        {
                            extract_file_from_targz_safe(
                                &raw,
                                &[plugin_fname.as_str()],
                                MAX_EXTRACTED_PLUGIN_BYTES,
                            )?
                        } else {
                            raw
                        }
                    } else if from.join(&tgz_fname).is_file() {
                        let raw = fs::read(from.join(&tgz_fname))?;
                        if let Some(ref sums) = optional_sums {
                            let expected = sums.get(&tgz_fname).ok_or_else(|| {
                                anyhow::anyhow!(
                                    "'{tgz_fname}' is missing from SHA256SUMS-{cli_version}.txt"
                                )
                            })?;
                            verify_sha256_const_time(&raw, expected, &tgz_fname)?;
                        }
                        extract_file_from_targz_safe(
                            &raw,
                            &[plugin_fname.as_str()],
                            MAX_EXTRACTED_PLUGIN_BYTES,
                        )?
                    } else if from.join(&plugin_fname).is_file() {
                        let raw = fs::read(from.join(&plugin_fname))?;
                        if let Some(ref sums) = optional_sums {
                            if let Some(expected) = sums.get(&plugin_fname) {
                                verify_sha256_const_time(&raw, expected, &plugin_fname)?;
                            }
                        }
                        raw
                    } else {
                        bail!(
                            "offline plugin source '{}' does not contain '{}' or '{}'",
                            from.display(),
                            tgz_fname,
                            plugin_fname
                        );
                    };

                    // Always verify the SOLPPLG2 Ed25519 manifest signature, platform, and CLI version lockstep!
                    let tmp_verify = install_dir.join(format!(
                        ".verify-{}-{}.solid-plugin",
                        slug,
                        std::process::id()
                    ));
                    fs::write(&tmp_verify, &plugin_bytes)?;
                    let verify_res =
                        VerifiedPlatformPlugin::open_and_verify(&tmp_verify, target, cli_version);
                    let _ = fs::remove_file(&tmp_verify);
                    let verified = verify_res?;

                    let dest = install_dir.join(&plugin_fname);
                    atomic_write_plugin(&dest, &plugin_bytes)?;
                    println!(
                        "Installed {} (Solid {}, target={}, runtime_hash={}...) -> {}",
                        plugin_fname,
                        cli_version,
                        target.label(),
                        &verified.manifest().runtime_hash[..12],
                        dest.display()
                    );
                }
                InstallTargetSpec::LanguageOrPages(lang) => {
                    let versioned = format!("solid-plugin-{lang}-{cli_version}.solid-plugin");
                    let plain = format!("{lang}.solid-plugin");
                    let src = if from.is_file() {
                        from.clone()
                    } else if from.join(&versioned).is_file() {
                        from.join(&versioned)
                    } else if from.join(&plain).is_file() {
                        from.join(&plain)
                    } else {
                        bail!(
                            "offline plugin source '{}' does not contain '{}' or '{}'",
                            from.display(),
                            versioned,
                            plain
                        );
                    };
                    let bytes = fs::read(&src)?;
                    if let Some(ref sums) = optional_sums {
                        if let Some(fname) = src.file_name().and_then(|s| s.to_str()) {
                            if let Some(expected) = sums.get(fname) {
                                verify_sha256_const_time(&bytes, expected, fname)?;
                            }
                        }
                    }
                    // Validate valid .solid envelope before installing.
                    solid_pkg::SolidArtifact::from_bytes(&bytes).with_context(|| {
                        format!("'{}' is not a valid .solid-plugin artifact", src.display())
                    })?;
                    let dest = install_dir.join(&plain);
                    atomic_write_plugin(&dest, &bytes)?;
                    println!("Installed {} (Solid {}) -> {}", plain, cli_version, dest.display());
                }
            }
        }
        return Ok(());
    }

    // Online explicit installation locked strictly to `env!("CARGO_PKG_VERSION")` (NEVER `latest.json`!).
    let raw_base_url = std::env::var("SOLID_BASE_URL")
        .unwrap_or_else(|_| "https://solid.grexie.com".to_string());
    let base_url = validate_download_base_url(&raw_base_url)?;
    let require_tls = base_url.starts_with("https://");

    let sums_name = format!("SHA256SUMS-{cli_version}.txt");
    let sums_url = format!("{base_url}/downloads/{sums_name}");
    let sig_url = format!("{base_url}/downloads/{sums_name}.sig");
    let sums_bytes = curl_download_to_vec(&sums_url, require_tls)
        .with_context(|| format!("failed to fetch signed checksums for Solid {cli_version}"))?;
    let sig_bytes = curl_download_to_vec(&sig_url, require_tls)
        .with_context(|| format!("failed to fetch checksum signature for Solid {cli_version}"))?;
    let checksums = verify_and_parse_signed_checksums(&sums_bytes, &sig_bytes, &vk)?;

    for spec in specs {
        match spec {
            InstallTargetSpec::PlatformRuntime(target) => {
                let slug = target.slug();
                let tgz_fname = format!("solid-pkg-{slug}-{cli_version}.tar.gz");
                let plugin_fname = format!("pkg-{slug}.solid-plugin");
                let expected_sha = checksums.get(&tgz_fname).ok_or_else(|| {
                    anyhow::anyhow!(
                        "'{tgz_fname}' is not listed in verified {sums_name} for Solid {cli_version}"
                    )
                })?;
                let url = format!("{base_url}/downloads/{tgz_fname}");
                eprintln!("Downloading {tgz_fname} (Solid {cli_version})...");
                let tgz_bytes = curl_download_to_vec(&url, require_tls)?;
                verify_sha256_const_time(&tgz_bytes, expected_sha, &tgz_fname)?;

                let plugin_bytes = extract_file_from_targz_safe(
                    &tgz_bytes,
                    &[plugin_fname.as_str()],
                    MAX_EXTRACTED_PLUGIN_BYTES,
                )?;

                // Verify embedded SOLPPLG2 Ed25519 signature, platform, and CLI version lockstep!
                let tmp_verify = install_dir.join(format!(
                    ".verify-{}-{}.solid-plugin",
                    slug,
                    std::process::id()
                ));
                fs::write(&tmp_verify, &plugin_bytes)?;
                let verify_res =
                    VerifiedPlatformPlugin::open_and_verify(&tmp_verify, target, cli_version);
                let _ = fs::remove_file(&tmp_verify);
                let verified = verify_res?;

                let dest = install_dir.join(&plugin_fname);
                atomic_write_plugin(&dest, &plugin_bytes)?;
                println!(
                    "Installed {} (Solid {}, target={}, runtime_hash={}...) -> {}",
                    plugin_fname,
                    cli_version,
                    target.label(),
                    &verified.manifest().runtime_hash[..12],
                    dest.display()
                );
            }
            InstallTargetSpec::LanguageOrPages(lang) => {
                let remote_fname = format!("solid-plugin-{lang}-{cli_version}.solid-plugin");
                let local_fname = format!("{lang}.solid-plugin");
                let expected_sha = checksums.get(&remote_fname).ok_or_else(|| {
                    anyhow::anyhow!(
                        "'{remote_fname}' is not listed in verified {sums_name} for Solid {cli_version}"
                    )
                })?;
                let url = format!("{base_url}/downloads/{remote_fname}");
                eprintln!("Downloading {remote_fname} (Solid {cli_version})...");
                let bytes = curl_download_to_vec(&url, require_tls)?;
                verify_sha256_const_time(&bytes, expected_sha, &remote_fname)?;
                solid_pkg::SolidArtifact::from_bytes(&bytes)?;
                let dest = install_dir.join(&local_fname);
                atomic_write_plugin(&dest, &bytes)?;
                println!(
                    "Installed {} (Solid {}) -> {}",
                    local_fname,
                    cli_version,
                    dest.display()
                );
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn build_raw_targz(entry_name: &str, entry_type: tar::EntryType, data: &[u8]) -> Vec<u8> {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut tar_bytes = Vec::new();
            let mut hdr = tar::Header::new_gnu();
            hdr.set_entry_type(entry_type);
            hdr.set_size(if entry_type.is_file() { data.len() as u64 } else { 0 });
            hdr.set_mode(0o644);
            let name_bytes = entry_name.as_bytes();
            let raw = hdr.as_gnu_mut().unwrap();
            raw.name[..name_bytes.len()].copy_from_slice(name_bytes);
            hdr.set_cksum();
            tar_bytes.extend_from_slice(hdr.as_bytes());
            if entry_type.is_file() {
                tar_bytes.extend_from_slice(data);
                let pad = (512 - (data.len() % 512)) % 512;
                tar_bytes.extend(std::iter::repeat_n(0u8, pad));
            }
            tar_bytes.extend(std::iter::repeat_n(0u8, 1024));
            use std::io::Write;
            gz.write_all(&tar_bytes).unwrap();
        }
        gz.finish().unwrap()
    }

    #[test]
    fn solid_017_plugin_extractor_rejects_tar_slip_absolute_paths_and_symlinks() {
        let good = build_raw_targz(
            "pkg-linux-amd64.solid-plugin",
            tar::EntryType::Regular,
            b"SOLPPLG2ok",
        );
        let extracted =
            extract_file_from_targz_safe(&good, &["pkg-linux-amd64.solid-plugin"], 1024 * 1024)
                .unwrap();
        assert_eq!(extracted, b"SOLPPLG2ok");

        let slip = build_raw_targz(
            "../evil/pkg-linux-amd64.solid-plugin",
            tar::EntryType::Regular,
            b"SOLPPLG2",
        );
        assert!(extract_file_from_targz_safe(&slip, &["pkg-linux-amd64.solid-plugin"], 1024 * 1024).is_err());

        let abs = build_raw_targz(
            "/etc/pkg-linux-amd64.solid-plugin",
            tar::EntryType::Regular,
            b"SOLPPLG2",
        );
        assert!(extract_file_from_targz_safe(&abs, &["pkg-linux-amd64.solid-plugin"], 1024 * 1024).is_err());

        let sym = build_raw_targz("pkg-linux-amd64.solid-plugin", tar::EntryType::Symlink, b"");
        assert!(extract_file_from_targz_safe(&sym, &["pkg-linux-amd64.solid-plugin"], 1024 * 1024).is_err());

        let hard = build_raw_targz("pkg-linux-amd64.solid-plugin", tar::EntryType::Link, b"");
        assert!(extract_file_from_targz_safe(&hard, &["pkg-linux-amd64.solid-plugin"], 1024 * 1024).is_err());
    }

    #[test]
    fn solid_017_signed_checksums_verification_fails_closed() {
        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let vk = sk.verifying_key();
        let payload = b"plugin-archive-bytes";
        let sha = hex::encode(Sha256::digest(payload));
        let sums = format!("{sha}  solid-pkg-linux-amd64-0.9.1.tar.gz\n");
        let sig = sk.sign(sums.as_bytes());
        let sig_hex = hex::encode(sig.to_bytes());

        let parsed = verify_and_parse_signed_checksums(sums.as_bytes(), sig_hex.as_bytes(), &vk).unwrap();
        assert_eq!(parsed["solid-pkg-linux-amd64-0.9.1.tar.gz"], sha);
        verify_sha256_const_time(payload, &sha, "test").unwrap();
        assert!(verify_sha256_const_time(b"tampered", &sha, "test").is_err());

        // Tampered checksums or wrong key must fail closed!
        assert!(verify_and_parse_signed_checksums(b"tampered", sig_hex.as_bytes(), &vk).is_err());
        let wrong_vk = SigningKey::from_bytes(&[44u8; 32]).verifying_key();
        assert!(verify_and_parse_signed_checksums(sums.as_bytes(), sig_hex.as_bytes(), &wrong_vk).is_err());
    }

    #[test]
    fn solid_017_download_base_url_validation_blocks_injection_and_non_http_schemes() {
        assert_eq!(
            validate_download_base_url("https://solid.grexie.com/").unwrap(),
            "https://solid.grexie.com"
        );
        assert_eq!(
            validate_download_base_url("http://127.0.0.1:8080/mirror/").unwrap(),
            "http://127.0.0.1:8080/mirror"
        );
        assert!(validate_download_base_url("-K /etc/passwd").is_err());
        assert!(validate_download_base_url("--config=evil").is_err());
        assert!(validate_download_base_url("file:///etc/passwd").is_err());
        assert!(validate_download_base_url("ftp://evil.example").is_err());
        assert!(validate_download_base_url("https://evil.example\n-o /tmp/pwn").is_err());
        assert!(validate_download_base_url("https://evil.example -o /tmp/pwn").is_err());
        assert!(validate_download_base_url("https://").is_err());
        assert!(validate_download_base_url("https://user@evil.example").is_err());
    }
}
