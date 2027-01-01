#!/usr/bin/env python3
"""
Builds and Ed25519-signs all 6 composable platform runtime plugins
(`pkg-<slug>.solid-plugin`, SOLPPLG2 format) in lockstep with the Solid CLI version.

For each target (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`,
`windows/amd64`, `windows/arm64`):
1. Builds the zero-runtime bare-metal assembler (`solid-pkg-plugin.wasm`).
2. Cross-compiles `runtime/solid-rt-all` in a single Cargo invocation so every
   capability crate and shared dependency shares identical Rust ABI/SVH hashes.
3. Partitions every `.rlib` using the exact Cargo dependency DAG into 9 disjoint
   capability pieces (`core`, `net-tcp-tls`, `outbound-http`, `inbound-http`,
   `vfs`, `s3`, `crypto`, `ml-onnx`, `ui`) via GLB (lowest common ancestor),
   stripping unused `lib.rmeta` metadata and packing one clean `.a` archive per piece.
4. Collects minimal target CRT/system stubs (musl `self-contained`, normalized
   `libSystem.B.tbd`, minimal mingw import libs with `ws2_32.lib` isolated inside
   `net-tcp-tls`).
5. Invokes `solid-pkg-pack` to gzip-compress, SHA-256 hash, Ed25519-sign every
   piece + manifest, and self-verify every blob in `pkg-<slug>.solid-plugin`.
"""

import argparse
import glob
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUNTIME_DIR = os.path.join(ROOT, "runtime")
PLUGIN_CRATE = os.path.join(ROOT, "crates", "solid-pkg-plugin")

TARGETS = [
    {
        "label": "linux/amd64",
        "slug": "linux-amd64",
        "rust_target": "x86_64-unknown-linux-musl",
        "zig_target": "x86_64-linux-musl",
        "flavor": "gnu",
    },
    {
        "label": "linux/arm64",
        "slug": "linux-arm64",
        "rust_target": "aarch64-unknown-linux-musl",
        "zig_target": "aarch64-linux-musl",
        "flavor": "gnu",
    },
    {
        "label": "darwin/amd64",
        "slug": "darwin-amd64",
        "rust_target": "x86_64-apple-darwin",
        "zig_target": "x86_64-macos",
        "flavor": "darwin",
        "macos_min": "10.15",
    },
    {
        "label": "darwin/arm64",
        "slug": "darwin-arm64",
        "rust_target": "aarch64-apple-darwin",
        "zig_target": "aarch64-macos",
        "flavor": "darwin",
        "macos_min": "11.0",
    },
    {
        "label": "windows/amd64",
        "slug": "windows-amd64",
        "rust_target": "x86_64-pc-windows-gnullvm",
        "zig_target": "x86_64-windows-gnu",
        "flavor": "link",
    },
    {
        "label": "windows/arm64",
        "slug": "windows-arm64",
        "rust_target": "aarch64-pc-windows-gnullvm",
        "zig_target": "aarch64-windows-gnu",
        "flavor": "link",
    },
]

CAP_CRATES = {
    "solid-rt-core": "core",
    "solid-rt-net": "net-tcp-tls",
    "solid-rt-outbound-http": "outbound-http",
    "solid-rt-inbound-http": "inbound-http",
    "solid-rt-vfs": "vfs",
    "solid-rt-s3": "s3",
    "solid-rt-crypto": "crypto",
    "solid-rt-ml": "ml-onnx",
    "solid-rt-ui": "ui",
}

# Ancestors of each capability (inclusive) in the piece DAG, ordered deepest-first.
CAP_ANCESTORS = {
    "core": ["core"],
    "net-tcp-tls": ["net-tcp-tls", "core"],
    "outbound-http": ["outbound-http", "net-tcp-tls", "core"],
    "inbound-http": ["inbound-http", "net-tcp-tls", "core"],
    "vfs": ["vfs", "core"],
    "s3": ["s3", "vfs", "net-tcp-tls", "core"],
    "crypto": ["crypto", "core"],
    "ml-onnx": ["ml-onnx", "core"],
    "ui": ["ui", "core"],
}

CAP_DEPTH = {
    "core": 0,
    "net-tcp-tls": 1,
    "vfs": 1,
    "crypto": 1,
    "ml-onnx": 1,
    "ui": 1,
    "outbound-http": 2,
    "inbound-http": 2,
    "s3": 2,
}


def read_workspace_version():
    raw = open(os.path.join(ROOT, "Cargo.toml")).read()
    m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', raw)
    if not m:
        raise RuntimeError("failed to read workspace version from Cargo.toml")
    return m.group(1)


def read_wasmtime_version():
    for cand in (
        os.path.join(RUNTIME_DIR, "Cargo.lock"),
        os.path.join(ROOT, "Cargo.lock"),
    ):
        if os.path.isfile(cand):
            lock = open(cand).read()
            m = re.search(r'name = "wasmtime"\nversion = "([^"]+)"', lock)
            if m:
                return m.group(1)
    return "50.0.5"


def find_ar_tool():
    for cand in [
        "/opt/homebrew/opt/llvm@22/bin/llvm-ar",
        "/opt/homebrew/opt/llvm/bin/llvm-ar",
        shutil.which("llvm-ar"),
        shutil.which("zig"),
    ]:
        if cand and os.path.isfile(cand):
            return cand
    raise RuntimeError("neither llvm-ar nor zig found on PATH")


def run_ar(ar_tool, args, cwd=None):
    if os.path.basename(ar_tool) == "zig":
        cmd = [ar_tool, "ar"] + args
    else:
        cmd = [ar_tool] + args
    subprocess.run(cmd, cwd=cwd, check=True)


def create_cc_wrappers(work_dir):
    zig_cc = os.path.join(work_dir, "zig-cc-wrapper.sh")
    with open(zig_cc, "w") as f:
        f.write(
            """#!/usr/bin/env bash
set -euo pipefail
args=()
skip_next=0
for a in "$@"; do
  if [ "$skip_next" -eq 1 ]; then skip_next=0; continue; fi
  case "$a" in
    -target|--target) skip_next=1 ;;
    --target=*|-mmacosx-version-min=*|-arch)
      if [ "$a" = "-arch" ]; then skip_next=1; fi
      ;;
    *) args+=("$a") ;;
  esac
done
exec zig cc -target "$SOLID_ZIG_TARGET" "${args[@]}"
"""
        )
    os.chmod(zig_cc, 0o755)

    zig_ar = os.path.join(work_dir, "zig-ar-wrapper.sh")
    with open(zig_ar, "w") as f:
        f.write('#!/usr/bin/env bash\nexec zig ar "$@"\n')
    os.chmod(zig_ar, 0o755)
    return zig_cc, zig_ar


def compute_crate_ownership(rust_target):
    """Uses `cargo metadata` on runtime/ to assign every Cargo package_id -> GLB capability."""
    meta = json.loads(
        subprocess.check_output(
            [
                "cargo",
                "metadata",
                "--manifest-path",
                os.path.join(RUNTIME_DIR, "Cargo.toml"),
                "--format-version",
                "1",
                "--filter-platform",
                rust_target,
            ],
            text=True,
        )
    )
    pkgs = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    name_to_id = {}
    for pid, p in pkgs.items():
        if p["name"] in CAP_CRATES:
            name_to_id[p["name"]] = pid

    cap_reach = {}
    for pkg_name, cap in CAP_CRATES.items():
        root_id = name_to_id[pkg_name]
        visited = set()
        stack = [root_id]
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            node = nodes.get(cur)
            if node:
                for dep in node.get("deps", []):
                    stack.append(dep["pkg"])
        cap_reach[cap] = visited

    # Assign ownership directly by exact Cargo `package_id` (handles multiple semver versions
    # of the same crate like `keccak 0.2` in core + `keccak 0.1` in crypto with zero collisions!).
    pkg_owner = {}
    for pid in pkgs:
        reaching = [cap for cap, reach in cap_reach.items() if pid in reach]
        if not reaching:
            continue
        common = None
        for c in reaching:
            anc = set(CAP_ANCESTORS[c])
            common = anc if common is None else (common & anc)
        best = max(common, key=lambda c: CAP_DEPTH[c])
        pkg_owner[pid] = best

    return pkg_owner


def extract_rlib_crate_name(rlib_path):
    base = os.path.basename(rlib_path)
    # Format: lib<crate_name>-<16hex>.rlib
    if base.startswith("lib"):
        base = base[3:]
    if base.endswith(".rlib"):
        base = base[:-5]
    if "-" in base:
        return base.rsplit("-", 1)[0]
    return base


def pack_rlibs_into_piece_archive(ar_tool, rlib_paths, out_archive, scratch_dir):
    """Extracts ONLY object files from rlibs (stripping unused lib.rmeta) and archives into one .a."""
    os.makedirs(scratch_dir, exist_ok=True)
    obj_files = []
    for idx, rlib in enumerate(rlib_paths):
        sub = os.path.join(scratch_dir, f"r{idx:03d}")
        os.makedirs(sub, exist_ok=True)
        run_ar(ar_tool, ["x", rlib], cwd=sub)
        for member in sorted(os.listdir(sub)):
            full = os.path.join(sub, member)
            if not os.path.isfile(full):
                continue
            if member == "lib.rmeta" or member.endswith(".rmeta") or member.startswith("__.SYMDEF"):
                continue
            # Rename with unique prefix so identically named .o files from different crates never collide.
            renamed = os.path.join(scratch_dir, f"m{idx:03d}_{member}")
            shutil.move(full, renamed)
            obj_files.append(renamed)
    if os.path.exists(out_archive):
        os.remove(out_archive)
    if not obj_files:
        # Create valid empty archive
        with open(out_archive, "wb") as f:
            f.write(b"!<arch>\n")
        return 0
    # Use response file (@list) so Windows/macOS argv limits are never hit.
    rsp = os.path.join(scratch_dir, "ar.rsp")
    with open(rsp, "w") as f:
        for o in obj_files:
            f.write(o + "\n")
    run_ar(ar_tool, ["rcs", out_archive, f"@{rsp}"])
    return len(obj_files)


def harvest_crt_files(target_cfg, sysroot, work_dir):
    """Returns (crt_prefix, crt_libs, crt_suffix, net_extra_libs) for the target."""
    rust_target = target_cfg["rust_target"]
    flavor = target_cfg["flavor"]
    crt_dir = os.path.join(work_dir, f"crt-{target_cfg['slug']}")
    os.makedirs(crt_dir, exist_ok=True)

    if flavor == "gnu":
        sc = os.path.join(sysroot, "lib", "rustlib", rust_target, "lib", "self-contained")
        prefix = [os.path.join(sc, f) for f in ("crt1.o", "crti.o", "crtbegin.o")]
        libs = [os.path.join(sc, f) for f in ("libc.a", "libunwind.a")]
        suffix = [os.path.join(sc, f) for f in ("crtend.o", "crtn.o")]
        for p in prefix + libs + suffix:
            if not os.path.isfile(p):
                raise RuntimeError(f"missing musl self-contained CRT file: {p}")
        return prefix, libs, suffix, []

    if flavor == "darwin":
        sdk = subprocess.check_output(["xcrun", "--show-sdk-path"], text=True).strip()
        src_tbd = os.path.join(sdk, "usr", "lib", "libSystem.B.tbd")
        dst_tbd = os.path.join(crt_dir, "libSystem.B.tbd")
        raw = open(src_tbd, "r").read()
        # Strip `arm64e.x1-*` entries (macOS 27 SDK) so older Linux LLD 18-21 parses cleanly!
        cleaned = re.sub(r",?\s*arm64e\.x1-[a-z0-9_-]+", "", raw)
        cleaned = re.sub(r"\[\s*,", "[", cleaned)
        with open(dst_tbd, "w") as f:
            f.write(cleaned)
        return [], [dst_tbd], [], []

    if flavor == "link":
        probe_cpp = os.path.join(crt_dir, "probe.cpp")
        with open(probe_cpp, "w") as f:
            f.write("int main(void) { return 0; }\n")
        probe_exe = os.path.join(crt_dir, "probe.exe")
        res = subprocess.run(
            [
                "zig",
                "c++",
                "-target",
                target_cfg["zig_target"],
                "-v",
                probe_cpp,
                "-lws2_32",
                "-luserenv",
                "-ldbghelp",
                "-lbcrypt",
                "-ladvapi32",
                "-lntdll",
                "-lkernel32",
                "-luser32",
                "-lshell32",
                "-lapi-ms-win-core-synch-l1-2-0",
                "-o",
                probe_exe,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        crt_libs = []
        net_libs = []
        seen = set()
        for line in res.stderr.splitlines():
            if line.strip().startswith("lld-link "):
                for tok in line.split():
                    tok = tok.strip('"')
                    if (
                        (tok.endswith(".lib") or tok.endswith(".obj"))
                        and os.path.isfile(tok)
                        and not tok.startswith("-")
                    ):
                        bn = os.path.basename(tok)
                        low = bn.lower()
                        if any(
                            skip in low
                            for skip in ("probe", "ubsan", "libc++", "c++.lib", "c++abi")
                        ):
                            continue
                        if bn in seen:
                            continue
                        seen.add(bn)
                        dst = os.path.join(crt_dir, bn)
                        shutil.copy2(tok, dst)
                        # Keep ws2_32.lib available at link time so lld-link resolves dead
                        # COMDAT references inside Rust's sysroot `std` object before `-OPT:REF`
                        # dead-strips them and omits WS2_32.dll from the final PE import table.
                        crt_libs.append(dst)
        return [], crt_libs, [], net_libs

    raise RuntimeError(f"unsupported flavor {flavor}")


def build_and_capture_runtime(target_cfg, zig_cc, zig_ar, work_dir):
    rust_target = target_cfg["rust_target"]
    slug = target_cfg["slug"]
    cap_dir = os.path.join(work_dir, f"cap-{slug}")
    os.makedirs(cap_dir, exist_ok=True)
    wrapper = os.path.join(cap_dir, "capture_linker.py")
    with open(wrapper, "w") as f:
        f.write(
            f"""#!/usr/bin/env python3
import json, os, shutil, sys
args = []
for a in sys.argv[1:]:
    if a.startswith("@"):
        args.extend(open(a[1:]).read().splitlines())
    else:
        args.append(a)
objs = []
rlibs = []
out = None
i = 0
while i < len(args):
    a = args[i].strip('"')
    if a == "-o" and i + 1 < len(args):
        out = args[i+1].strip('"')
        i += 2
        continue
    if a.startswith("/OUT:") or a.startswith("-OUT:"):
        out = a[5:]
    if a.endswith(".o") and os.path.isfile(a):
        bn = os.path.basename(a)
        if "symbols.o" in bn or "solid_rt_all." in bn:
            dst = os.path.join({cap_dir!r}, bn)
            shutil.copy2(a, dst)
            if dst not in objs:
                objs.append(dst)
    elif a.endswith(".rlib") and os.path.isfile(a):
        if a not in rlibs:
            rlibs.append(a)
    i += 1
json.dump({{"objs": objs, "rlibs": rlibs}}, open(os.path.join({cap_dir!r}, "captured.json"), "w"), indent=2)
if out:
    open(out, "wb").close()
"""
        )
    os.chmod(wrapper, 0o755)

    env = os.environ.copy()
    env_target = rust_target.replace("-", "_")
    if target_cfg["flavor"] == "darwin" and platform.system() == "Darwin":
        env[f"CC_{env_target}"] = "/usr/bin/clang"
        env[f"AR_{env_target}"] = "/usr/bin/ar"
        env["MACOSX_DEPLOYMENT_TARGET"] = target_cfg["macos_min"]
    else:
        env["SOLID_ZIG_TARGET"] = target_cfg["zig_target"]
        env[f"CC_{env_target}"] = zig_cc
        env[f"AR_{env_target}"] = zig_ar

    # Force relink of solid-rt-all bin so our capture linker always runs!
    for fpath in glob.glob(
        os.path.join(RUNTIME_DIR, "target", rust_target, "release", "solid-rt-all*")
    ):
        if os.path.isfile(fpath):
            os.remove(fpath)

    # First build `solid-rt-all --lib` with `--message-format=json` so Cargo tells us the
    # EXACT target `.rlib` path + `package_id` for every crate (filtering out host build-script/proc-macro
    # artifacts and preventing semver collisions like keccak 0.1 vs 0.2 or sysroot gimli vs crates.io gimli!).
    lib_proc = subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            os.path.join(RUNTIME_DIR, "Cargo.toml"),
            "--release",
            "--target",
            rust_target,
            "-p",
            "solid-rt-all",
            "--lib",
            "--message-format=json",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    pkg_owner = compute_crate_ownership(rust_target)
    rlibs_with_owner = {}  # exact rlib path -> owner capability
    target_marker = os.sep + rust_target + os.sep
    for line in lib_proc.stdout.splitlines():
        if not line.startswith("{"):
            continue
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        pid = msg.get("package_id", "")
        owner = pkg_owner.get(pid)
        if owner is None:
            continue
        for fn in msg.get("filenames", []):
            if fn.endswith(".rlib") and os.path.isfile(fn) and target_marker in fn:
                if extract_rlib_crate_name(fn) != "solid_rt_all":
                    rlibs_with_owner[fn] = owner

    # Then compile the bin with capture_linker to harvest exact entry .o files + rustlib std/core rlibs!
    subprocess.run(
        [
            "cargo",
            "rustc",
            "--manifest-path",
            os.path.join(RUNTIME_DIR, "Cargo.toml"),
            "--release",
            "--target",
            rust_target,
            "-p",
            "solid-rt-all",
            "--bin",
            "solid-rt-all",
            "--",
            "-C",
            f"linker={wrapper}",
        ],
        env=env,
        check=True,
    )

    captured = json.load(open(os.path.join(cap_dir, "captured.json")))
    for r in captured["rlibs"]:
        if r not in rlibs_with_owner and extract_rlib_crate_name(r) != "solid_rt_all":
            # Sysroot rlibs (std, core, alloc, compiler_builtins, panic_abort, unwind, rustc-std-workspace-*)
            # always belong to `core`.
            rlibs_with_owner[r] = "core"

    return captured["objs"], rlibs_with_owner


def build_bare_metal_assembler(slug):
    subprocess.run(
        [
            "cargo",
            "build",
            "--manifest-path",
            os.path.join(PLUGIN_CRATE, "Cargo.toml"),
            "--target",
            "wasm32-wasip2",
            "--release",
            "--no-default-features",
            "--features",
            f"platform-{slug}",
        ],
        check=True,
    )
    wasm_path = os.path.join(
        PLUGIN_CRATE, "target", "wasm32-wasip2", "release", "solid-pkg-plugin.wasm"
    )
    if not os.path.isfile(wasm_path):
        raise RuntimeError(f"missing bare-metal assembler wasm: {wasm_path}")
    return wasm_path


def main():
    parser = argparse.ArgumentParser(description="Build all 6 signed Solid platform runtime plugins")
    parser.add_argument(
        "--out-dir",
        default=os.path.join(ROOT, "target", "release"),
        help="Directory to write pkg-<slug>.solid-plugin files",
    )
    parser.add_argument(
        "--signing-key",
        default=os.environ.get("SOLID_RELEASE_SIGNING_KEY", "/Users/tim/.solid-release-signing.key"),
        help="Path to 32-byte hex Ed25519 release signing seed",
    )
    parser.add_argument(
        "--targets",
        default="all",
        help="Comma-separated target slugs or 'all'",
    )
    parser.add_argument(
        "--version",
        default=None,
        help="Override CLI/runtime version (defaults to Cargo.toml workspace version)",
    )
    parser.add_argument(
        "--skip-pack-build",
        action="store_true",
        help="Reuse existing target/release/solid-pkg-pack without running cargo build in root workspace",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.signing_key):
        sys.exit(f"error: signing key file not found: {args.signing_key}")

    cli_version = args.version or read_workspace_version()
    wt_version = read_wasmtime_version()
    os.makedirs(args.out_dir, exist_ok=True)

    pack_bin = os.path.join(ROOT, "target", "release", "solid-pkg-pack")
    if not (args.skip_pack_build and os.path.isfile(pack_bin)):
        print("==> Building solid-pkg-pack signer/packer...", flush=True)
        subprocess.run(
            ["cargo", "build", "--release", "-p", "solid-pkg", "--bin", "solid-pkg-pack"],
            cwd=ROOT,
            check=True,
        )
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    ar_tool = find_ar_tool()

    wanted = (
        TARGETS
        if args.targets == "all"
        else [t for t in TARGETS if t["slug"] in args.targets.split(",") or t["label"] in args.targets.split(",")]
    )
    if not wanted:
        sys.exit(f"error: no matching targets for --targets={args.targets}")

    work_dir = tempfile.mkdtemp(prefix="solid-pkg-plugins-build-")
    zig_cc, zig_ar = create_cc_wrappers(work_dir)
    report = []

    try:
        for t in wanted:
            slug = t["slug"]
            print(f"\n============================================================", flush=True)
            print(f"==> Building pkg-{slug}.solid-plugin ({t['label']} / {t['rust_target']}) for Solid {cli_version}", flush=True)
            print(f"============================================================", flush=True)

            bm_wasm = build_bare_metal_assembler(slug)
            bm_copy = os.path.join(work_dir, f"solid-pkg-plugin-{slug}.wasm")
            shutil.copy2(bm_wasm, bm_copy)

            entry_objs, rlibs_with_owner = build_and_capture_runtime(
                t, zig_cc, zig_ar, work_dir
            )
            crt_prefix, crt_libs, crt_suffix, net_extra_libs = harvest_crt_files(
                t, sysroot, work_dir
            )

            # Group rlibs into the 9 disjoint capability buckets (zero collisions across semver/sysroot!)
            cap_rlibs = {cap: [] for cap in CAP_CRATES.values()}
            for rpath, owner in sorted(rlibs_with_owner.items()):
                cap_rlibs[owner].append(rpath)

            # Safety assertion: verify zero networking crates landed in core/vfs/crypto/ml-onnx/ui!
            forbidden_in_non_net = ("tokio", "mio", "socket2", "hyper", "rustls", "ring", "webpki", "wasmtime_wasi_http")
            for non_net_cap in ("core", "vfs", "crypto", "ml-onnx", "ui"):
                for rp in cap_rlibs[non_net_cap]:
                    cn = extract_rlib_crate_name(rp)
                    for bad in forbidden_in_non_net:
                        if cn == bad or cn.startswith(bad + "_"):
                            raise RuntimeError(
                                f"SECURITY VIOLATION: networking crate '{cn}' leaked into non-network piece '{non_net_cap}'!"
                            )

            pieces_spec = {}
            pieces_dir = os.path.join(work_dir, f"pieces-{slug}")
            os.makedirs(pieces_dir, exist_ok=True)
            for cap in (
                "core",
                "net-tcp-tls",
                "outbound-http",
                "inbound-http",
                "vfs",
                "s3",
                "crypto",
                "ml-onnx",
                "ui",
            ):
                piece_a = os.path.join(pieces_dir, f"libsolid_piece_{cap.replace('-', '_')}.a")
                obj_count = pack_rlibs_into_piece_archive(
                    ar_tool,
                    cap_rlibs[cap],
                    piece_a,
                    os.path.join(work_dir, f"unpack-{slug}-{cap}"),
                )
                sz = os.path.getsize(piece_a)
                print(
                    f"  piece {cap:<14}: {len(cap_rlibs[cap]):>3} crates, {obj_count:>4} objs -> {sz:>10,} bytes",
                    flush=True,
                )
                piece_files = [piece_a]
                if cap == "net-tcp-tls" and net_extra_libs:
                    piece_files.extend(net_extra_libs)
                pieces_spec[cap] = piece_files

            spec_path = os.path.join(work_dir, f"spec-{slug}.json")
            out_plugin = os.path.join(args.out_dir, f"pkg-{slug}.solid-plugin")
            spec = {
                "cli_version": cli_version,
                "runtime_version": cli_version,
                "platform": t["label"],
                "wasmtime_version": wt_version,
                "bare_metal_assembler": bm_copy,
                "entry_objects": entry_objs,
                "crt_prefix": crt_prefix,
                "crt_libs": crt_libs,
                "crt_suffix": crt_suffix,
                "pieces": pieces_spec,
            }
            json.dump(spec, open(spec_path, "w"), indent=2)

            res = subprocess.check_output(
                [pack_bin, "pack", spec_path, args.signing_key, out_plugin],
                text=True,
            )
            info = json.loads(res)
            report.append(info)
            print(
                f"  => SIGNED {out_plugin}: compressed={info['compressed_bytes']:,} B, "
                f"pieces_uncompressed={info['pieces_uncompressed_bytes']:,} B, "
                f"runtime_hash={info['runtime_hash'][:16]}...",
                flush=True,
            )

        report_path = os.path.join(args.out_dir, "pkg-plugins-report.json")
        json.dump(report, open(report_path, "w"), indent=2)
        print(f"\nBuilt and verified {len(report)} platform runtime plugin(s). Report: {report_path}")
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
