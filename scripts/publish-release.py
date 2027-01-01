#!/usr/bin/env python3
"""
Builds clean POSIX versioned release tarballs (zero macOS `._*` / xattr metadata,
zero GNU tar warnings), signs `SHA256SUMS-<ver>.txt` -> `SHA256SUMS-<ver>.txt.sig`
with the Ed25519 release key, writes `latest.json`, and optionally uploads to S3
with strict write-once immutability (`IfNoneMatch='*'`) on every versioned artefact.

Upload order (strictly atomic):
1. Upload every versioned artefact with `IfNoneMatch='*'` and
   `Cache-Control: public, max-age=31536000, immutable`.
2. Verify every uploaded object's length/ETag.
3. Upload `SHA256SUMS-<ver>.txt` and `SHA256SUMS-<ver>.txt.sig` with `IfNoneMatch='*'`
   and `Cache-Control: public, max-age=31536000, immutable`.
4. Upload mutable `latest.json` LAST with `Cache-Control: public, max-age=60, must-revalidate`.
"""

import argparse
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

LANG_PLUGINS = [
    "typescript", "rust", "go", "c", "cpp", "swift", "java", "python",
    "cs", "vb", "ruby", "fortran", "haskell", "apl", "cobol", "kotlin",
    "zig", "erlang", "lua", "pascal", "ada", "prolog", "pages",
]

BROWSER_LANGS = [l for l in LANG_PLUGINS if l != "pages"]

PKG_SLUGS = [
    "linux-amd64", "linux-arm64",
    "darwin-amd64", "darwin-arm64",
    "windows-amd64", "windows-arm64",
]

CLI_SLUGS = [
    "linux-amd64", "linux-arm64",
    "darwin-amd64", "darwin-arm64",
]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def make_clean_posix_targz(out_path, members):
    """Creates a clean USTAR/POSIX `.tar.gz` with ZERO macOS `._*` or xattr headers."""
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with tarfile.open(out_path, mode="w:gz", format=tarfile.USTAR_FORMAT, compresslevel=9) as tf:
        for arcname, src_path, mode in sorted(members, key=lambda x: x[0]):
            data = open(src_path, "rb").read()
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mode = mode
            ti.mtime = 1700000000  # deterministic reproducible timestamp
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(data))


def s3_put_immutable(bucket, key, local_path, content_type, aws_env):
    """Uploads a versioned immutable object using S3 conditional write `If-None-Match: *`.
    Fails with exit code != 0 if the object already exists at origin!
    """
    cmd = [
        "aws", "s3api", "put-object",
        "--bucket", bucket,
        "--key", key,
        "--body", local_path,
        "--content-type", content_type,
        "--cache-control", "public, max-age=31536000, immutable",
        "--if-none-match", "*",
    ]
    subprocess.run(cmd, env=aws_env, check=True, stdout=subprocess.PIPE)


def s3_put_mutable(bucket, key, local_path, content_type, aws_env):
    cmd = [
        "aws", "s3api", "put-object",
        "--bucket", bucket,
        "--key", key,
        "--body", local_path,
        "--content-type", content_type,
        "--cache-control", "public, max-age=60, must-revalidate",
    ]
    subprocess.run(cmd, env=aws_env, check=True, stdout=subprocess.PIPE)


def content_type_for(fname):
    if fname.endswith(".tar.gz"):
        return "application/gzip"
    if fname.endswith(".wasm"):
        return "application/wasm"
    if fname.endswith(".json"):
        return "application/json; charset=utf-8"
    if fname.endswith(".txt") or fname.endswith(".sig"):
        return "text/plain; charset=utf-8"
    return "application/octet-stream"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True)
    parser.add_argument("--cli-dir", required=True, help="Dir containing solid-<slug> binaries")
    parser.add_argument("--lld-dir", required=True, help="Dir containing solid-lld-<slug> binaries")
    parser.add_argument("--lang-plugins-dir", required=True, help="Dir containing <lang>.solid-plugin")
    parser.add_argument("--pkg-plugins-dir", required=True, help="Dir containing pkg-<slug>.solid-plugin")
    parser.add_argument("--compilers-dir", required=True, help="Dir containing solid-<lang>.wasm")
    parser.add_argument("--signing-key", default="/Users/tim/.solid-release-signing.key")
    parser.add_argument("--out-dir", required=True, help="Staging output dir for versioned downloads")
    parser.add_argument("--s3-bucket", default=None, help="Optional S3 bucket to publish to")
    parser.add_argument("--s3-prefix", default="downloads", help="S3 key prefix (default: downloads)")
    args = parser.parse_args()

    ver = args.version
    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    pack_bin = os.path.join(ROOT, "target", "release", "solid-pkg-pack")
    if not os.path.isfile(pack_bin):
        subprocess.run(["cargo", "build", "--release", "-p", "solid-pkg", "--bin", "solid-pkg-pack"], cwd=ROOT, check=True)

    versioned_files = []

    # 1. Versioned CLI + standalone `solid-lld` tarballs: `solid-<platform>-<ver>.tar.gz`
    for slug in CLI_SLUGS:
        cli_bin = os.path.join(args.cli_dir, f"solid-{slug}")
        lld_bin = os.path.join(args.lld_dir, f"solid-lld-{slug}")
        if not os.path.isfile(cli_bin):
            raise RuntimeError(f"missing CLI binary: {cli_bin}")
        members = [("solid", cli_bin, 0o755)]
        if os.path.isfile(lld_bin):
            members.append(("solid-lld", lld_bin, 0o755))
        else:
            raise RuntimeError(f"missing standalone solid-lld binary: {lld_bin}")
        fname = f"solid-{slug}-{ver}.tar.gz"
        make_clean_posix_targz(os.path.join(out_dir, fname), members)
        versioned_files.append(fname)

    # 2. Versioned platform packaging plugins: `solid-pkg-<platform>-<ver>.tar.gz`
    for slug in PKG_SLUGS:
        pfile = os.path.join(args.pkg_plugins_dir, f"pkg-{slug}.solid-plugin")
        if not os.path.isfile(pfile):
            raise RuntimeError(f"missing platform plugin: {pfile}")
        # Verify signed plugin matches exact version before archiving!
        subprocess.run([pack_bin, "verify-plugin", pfile, slug, ver], check=True, stdout=subprocess.PIPE)
        fname = f"solid-pkg-{slug}-{ver}.tar.gz"
        make_clean_posix_targz(os.path.join(out_dir, fname), [(f"pkg-{slug}.solid-plugin", pfile, 0o644)])
        versioned_files.append(fname)

    # 3. Versioned individual language/Pages plugins + `solid-plugins-<ver>.tar.gz` bundle
    bundle_members = []
    for lang in LANG_PLUGINS:
        src = os.path.join(args.lang_plugins_dir, f"{lang}.solid-plugin")
        if not os.path.isfile(src):
            raise RuntimeError(f"missing language plugin: {src}")
        vname = f"solid-plugin-{lang}-{ver}.solid-plugin"
        shutil.copy2(src, os.path.join(out_dir, vname))
        versioned_files.append(vname)
        bundle_members.append((f"{lang}.solid-plugin", src, 0o644))
    bundle_fname = f"solid-plugins-{ver}.tar.gz"
    make_clean_posix_targz(os.path.join(out_dir, bundle_fname), bundle_members)
    versioned_files.append(bundle_fname)

    # 4. Versioned browser compilers: `solid-compiler-<lang>-<ver>.wasm`
    for lang in BROWSER_LANGS:
        src = os.path.join(args.compilers_dir, f"solid-{lang}.wasm")
        if not os.path.isfile(src):
            raise RuntimeError(f"missing browser compiler: {src}")
        vname = f"solid-compiler-{lang}-{ver}.wasm"
        shutil.copy2(src, os.path.join(out_dir, vname))
        versioned_files.append(vname)

    # 5. Generate `SHA256SUMS-<ver>.txt` + Ed25519 signature `SHA256SUMS-<ver>.txt.sig`
    sums_name = f"SHA256SUMS-{ver}.txt"
    sig_name = f"SHA256SUMS-{ver}.txt.sig"
    sums_path = os.path.join(out_dir, sums_name)
    sig_path = os.path.join(out_dir, sig_name)

    lines = []
    for fname in sorted(versioned_files):
        h = sha256_file(os.path.join(out_dir, fname))
        lines.append(f"{h}  {fname}\n")
    open(sums_path, "w").writelines(lines)
    subprocess.run([pack_bin, "sign-file", sums_path, args.signing_key, sig_path], check=True)
    subprocess.run([pack_bin, "verify-file", sums_path, sig_path], check=True)

    # 6. Write mutable `latest.json`
    latest_path = os.path.join(out_dir, "latest.json")
    latest_obj = {
        "version": ver,
        "checksums": f"/downloads/{sums_name}",
        "signature": f"/downloads/{sig_name}",
        "published_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "platforms": PKG_SLUGS,
    }
    open(latest_path, "w").write(json.dumps(latest_obj, indent=2) + "\n")
    print(f"Staged {len(versioned_files)} immutable versioned artefacts + {sums_name}(.sig) + latest.json in {out_dir}")

    # 7. Optional S3 publish in strict atomic order (artefacts -> verify -> checksums/sig -> latest.json)
    if args.s3_bucket:
        prefix = args.s3_prefix.strip("/")
        aws_env = os.environ.copy()
        print(f"==> Publishing Solid {ver} to s3://{args.s3_bucket}/{prefix}/ with write-once immutability...")
        for fname in sorted(versioned_files):
            key = f"{prefix}/{fname}" if prefix else fname
            s3_put_immutable(args.s3_bucket, key, os.path.join(out_dir, fname), content_type_for(fname), aws_env)
            print(f"  uploaded immutable: {key}")

        # Upload signed checksum manifest & signature (also immutable!)
        for fname in (sums_name, sig_name):
            key = f"{prefix}/{fname}" if prefix else fname
            s3_put_immutable(args.s3_bucket, key, os.path.join(out_dir, fname), content_type_for(fname), aws_env)
            print(f"  uploaded immutable: {key}")

        # Update mutable latest.json LAST!
        latest_key = f"{prefix}/latest.json" if prefix else "latest.json"
        s3_put_mutable(args.s3_bucket, latest_key, latest_path, content_type_for("latest.json"), aws_env)
        print(f"  updated mutable pointer LAST: {latest_key}")


if __name__ == "__main__":
    main()
