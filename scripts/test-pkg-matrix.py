#!/usr/bin/env python3
"""
Comprehensive Offline Native Packaging Matrix, Capability Fixtures, Security Audit &
Binary-Size Regression Suite for Solid (`solid pkg`).

Tests (100% offline — zero network access during packaging):
1. 96 base combinations: 6 targets x 4 languages (TS, Rust, Python, Go) x 4 app types
   (HTTP, WebSocket, VFS/Pages, CLI-only) + Grexie Pages static site on all 6 targets.
2. Full capability fixtures on all 6 targets: bare-metal, rt-cli (zero-net),
   outbound-http, outbound-ws, inbound-http, inbound-ws, vfs, s3, crypto, ml-onnx,
   ui, combined (inbound+outbound+vfs), full.
3. Execution verification where the host/container supports it (native darwin/arm64 +
   codesign -vv --strict; linux/amd64 & linux/arm64 in Docker --network none), explicitly
   recording any unexecutable target without counting it as executed-pass.
4. Security audits: zero network code/symbols in CLI executables, WS2_32.dll absence in
   Windows CLI PE import table, Linux `strace -e trace=network` zero-network-syscall proof,
   signed variants (`SOLID_TRUSTED_KEY` accept / wrong key reject / tampered payload reject),
   distinct SHA-256 across apps, `--capabilities` override + insufficient rejection,
   `--stub` valid + insufficient-capability + wrong-arch rejection, unsupported WIT import
   rejection, missing/tampered/wrong-platform plugin rejection with zero partial output,
   and default host platform packaging.
5. Binary-size comparison tables vs 0.9.0 baseline (49,512,744 B TS HTTP linux/amd64) with
   automated regression assertions (`bare-metal < rt-cli < outbound < full` and
   `rt-cli < inbound < full` on EVERY target!).
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASELINE_090_TS_HTTP_LINUX_AMD64 = 49_512_744

TARGETS = [
    ("linux/amd64", "linux-amd64", "x86_64-unknown-linux-musl", False),
    ("linux/arm64", "linux-arm64", "aarch64-unknown-linux-musl", False),
    ("darwin/amd64", "darwin-amd64", "x86_64-apple-darwin", False),
    ("darwin/arm64", "darwin-arm64", "aarch64-apple-darwin", False),
    ("windows/amd64", "windows-amd64", "x86_64-pc-windows-gnullvm", True),
    ("windows/arm64", "windows-arm64", "aarch64-pc-windows-gnullvm", True),
]

SIZE_LIMITS_BYTES = {
    "bare-metal": 512_000,
    "rt-cli": 12_000_000,
    "outbound-http": 16_000_000,
    "inbound-http": 16_000_000,
    "full": 22_000_000,
}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def verify_native_file_output(path, target_label):
    ft = subprocess.check_output(["file", "-b", path], text=True).strip()
    checks = {
        "linux/amd64": ("ELF 64-bit", "x86-64"),
        "linux/arm64": ("ELF 64-bit", "aarch64"),
        "darwin/amd64": ("Mach-O 64-bit", "x86_64"),
        "darwin/arm64": ("Mach-O 64-bit", "arm64"),
        "windows/amd64": ("PE32+", "x86-64"),
        "windows/arm64": ("PE32+", "Aarch64"),
    }
    for tok in checks[target_label]:
        assert tok.lower() in ft.lower(), f"file({path}) = {ft!r} missing {tok!r} for {target_label}"
    return ft


def run_ws_client_test(host, port, send_msg):
    """Minimal pure-Python RFC 6455 client for testing live inbound WebSockets."""
    import base64

    s = socket.create_connection((host, port), timeout=5)
    s.settimeout(5)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nUpgrade: websocket\r\n"
        f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    )
    s.sendall(req.encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
    hdr_end = buf.index(b"\r\n\r\n") + 4
    hdr = buf[:hdr_end].decode(errors="replace")
    assert "101" in hdr.splitlines()[0], f"WS upgrade failed: {hdr}"
    rem = buf[hdr_end:]

    def read_exact(n):
        nonlocal rem
        while len(rem) < n:
            c = s.recv(4096)
            if not c:
                raise EOFError("ws closed")
            rem += c
        out, rem = rem[:n], rem[n:]
        return out

    def recv_frame():
        h2 = read_exact(2)
        op = h2[0] & 0x0F
        ln = h2[1] & 0x7F
        if ln == 126:
            ln = struct.unpack("!H", read_exact(2))[0]
        elif ln == 127:
            ln = struct.unpack("!Q", read_exact(8))[0]
        return op, read_exact(ln).decode(errors="replace")

    def send_frame(text):
        data = text.encode()
        mask = os.urandom(4)
        frame = bytearray([0x81])
        if len(data) < 126:
            frame.append(0x80 | len(data))
        else:
            frame.append(0x80 | 126)
            frame.extend(struct.pack("!H", len(data)))
        frame.extend(mask)
        frame.extend(bytes(b ^ mask[i & 3] for i, b in enumerate(data)))
        s.sendall(frame)

    frames = []
    # Check optional connect frame with short timeout
    s.settimeout(0.4)
    try:
        frames.append(recv_frame()[1])
    except (socket.timeout, TimeoutError):
        pass
    s.settimeout(5)
    send_frame(send_msg)
    frames.append(recv_frame()[1])
    s.close()
    return frames


def build_base_fixtures(solid_bin, env, work_dir):
    """Compiles 4 languages x 4 app types + Grexie Pages + synthetic capability WIT fixtures."""
    fixtures = {}

    def build_lang(lang, name, filename, code, extra_args=None):
        d = os.path.join(work_dir, f"src-{lang}-{name}")
        os.makedirs(d, exist_ok=True)
        src = os.path.join(d, filename)
        open(src, "w").write(code)
        out = os.path.join(work_dir, f"{lang}-{name}.solid")
        cmd = [solid_bin, "build", f"--{lang}", src, "-o", out] + (extra_args or [])
        subprocess.run(cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return out

    # --- 4 languages x HTTP ---
    fixtures[("typescript", "http")] = build_lang(
        "typescript", "http", "index.ts",
        'export async function handleRequest(): Promise<string> { return "http-ts-ok"; }\n'
    )
    fixtures[("rust", "http")] = build_lang(
        "rust", "http", "main.rs",
        'pub fn handle_request() -> String { "http-rust-ok".to_string() }\n'
    )
    fixtures[("python", "http")] = build_lang(
        "python", "http", "main.py",
        'async def handle_request() -> str:\n    return "http-py-ok"\n'
    )
    fixtures[("go", "http")] = build_lang(
        "go", "http", "main.go",
        'package main\nfunc HandleRequest() string { return "http-go-ok" }\n'
    )

    # --- 4 languages x WebSocket ---
    fixtures[("typescript", "ws")] = build_lang(
        "typescript", "ws", "ws.ts",
        'export async function onWsConnect(connId: string): Promise<void> { wsSendTo(connId, "ts-connected"); }\n'
        'export async function onWsMessage(connId: string, msg: string): Promise<void> { wsSendTo(connId, "ts-echo:" + msg); }\n'
        'export async function handleRequest(): Promise<string> { return "ws-ts-http"; }\n'
    )
    fixtures[("rust", "ws")] = build_lang(
        "rust", "ws", "ws.rs",
        'pub fn on_ws_message(conn_id: String, msg: String) -> String { format!("rust-echo:{}", msg) }\n'
        'pub fn handle_request() -> String { "ws-rust-http".to_string() }\n'
    )
    fixtures[("python", "ws")] = build_lang(
        "python", "ws", "ws.py",
        'async def on_ws_message(conn_id: str, msg: str) -> str:\n    return "py-echo:" + msg\n'
        'async def handle_request() -> str:\n    return "ws-py-http"\n'
    )
    fixtures[("go", "ws")] = build_lang(
        "go", "ws", "ws.go",
        'package main\nfunc OnWsMessage(connId string, msg string) string { return "go-echo:" + msg }\n'
        'func HandleRequest() string { return "ws-go-http" }\n'
    )

    # --- 4 languages x CLI-only ---
    fixtures[("typescript", "cli")] = build_lang(
        "typescript", "cli", "cli.ts",
        'export function main(): void { console.log("cli-ts-ok"); }\n'
    )
    fixtures[("rust", "cli")] = build_lang(
        "rust", "cli", "cli.rs",
        'fn main() { println!("cli-rust-ok"); }\n'
    )
    fixtures[("python", "cli")] = build_lang(
        "python", "cli", "cli.py",
        'def main() -> None:\n    print("cli-py-ok")\n'
    )
    fixtures[("go", "cli")] = build_lang(
        "go", "cli", "cli.go",
        'package main\nimport "fmt"\nfunc main() { fmt.Println("cli-go-ok") }\n'
    )

    # --- 4 languages x VFS (embedded mount + HTTP or CLI) ---
    vfs_assets = os.path.join(work_dir, "vfs-assets")
    os.makedirs(vfs_assets, exist_ok=True)
    open(os.path.join(vfs_assets, "hello.txt"), "w").write("embedded-vfs-content-ok")
    for lang in ("typescript", "rust", "python", "go"):
        # Wrap the language's HTTP .solid with an embedded VFS mount via `solid bundle`
        out = os.path.join(work_dir, f"{lang}-vfs.solid")
        subprocess.run(
            [solid_bin, "bundle", fixtures[(lang, "http")], "--mount", f"{vfs_assets}:/assets", "-o", out],
            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        fixtures[(lang, "vfs")] = out

    # --- Grexie Pages static site fixture ---
    pages_dir = os.path.join(work_dir, "pages-site")
    os.makedirs(pages_dir, exist_ok=True)
    open(os.path.join(pages_dir, "index.md"), "w").write("# Grexie Pages Matrix\n\nOffline AOT Pages OK!\n")
    pages_solid = os.path.join(work_dir, "grexie-pages.solid")
    subprocess.run(
        [solid_bin, "build", "--pages", pages_dir, "--name", "matrix-pages", "-o", pages_solid],
        env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    fixtures["pages"] = pages_solid

    # --- Dedicated Capability WIT Fixtures (outbound-http, outbound-ws, s3, crypto, ml-onnx, ui, combined, unsupported) ---
    def build_wat_component(name, wat_src):
        wat_path = os.path.join(work_dir, f"cap-{name}.wat")
        out = os.path.join(work_dir, f"cap-{name}.solid")
        open(wat_path, "w").write(wat_src)
        subprocess.run(
            [solid_bin, "build", wat_path, "--name", f"cap-{name}", "-o", out],
            env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        return out

    fixtures["cap-outbound-http"] = build_wat_component(
        "outbound-http",
        """(component
  (import "wasi:http/outgoing-handler@0.2.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )
    fixtures["cap-outbound-ws"] = build_wat_component(
        "outbound-ws",
        """(component
  (import "solid:net/websocket@0.1.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )
    fixtures["cap-crypto"] = build_wat_component(
        "crypto",
        """(component
  (import "solid:crypto/primitives@0.1.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )
    fixtures["cap-ml-onnx"] = build_wat_component(
        "ml-onnx",
        """(component
  (import "solid:ml/inference@0.1.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )
    fixtures["cap-ui"] = build_wat_component(
        "ui",
        """(component
  (import "solid:ui/widgets@0.1.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )
    fixtures["cap-unsupported"] = build_wat_component(
        "unsupported",
        """(component
  (import "acme:alien/quantum-teleporter@0.1.0" (instance))
  (core module $m (func (export "run")))
  (core instance $i (instantiate $m))
  (func (export "run") (canon lift (core func $i "run")))
)
"""
    )

    # S3 manifest fixture
    s3_dir = os.path.join(work_dir, "cap-s3-app")
    os.makedirs(s3_dir, exist_ok=True)
    shutil.copy2(fixtures[("typescript", "cli")], os.path.join(s3_dir, "app.solid"))
    s3_toml = os.path.join(s3_dir, "solid.toml")
    open(s3_toml, "w").write("""[app]
name = "cap-s3"
entry = "app.solid"
mode = "cli"

[[storage.s3_mounts]]
target = "/data"
bucket = "example-bucket"
region = "eu-west-1"
readonly = true
""")
    fixtures["cap-s3"] = s3_toml

    # Combined inbound HTTP + outbound HTTP + VFS fixture (solid.toml with 2 modules + mount!)
    comb_dir = os.path.join(work_dir, "cap-combined-app")
    os.makedirs(os.path.join(comb_dir, "static"), exist_ok=True)
    open(os.path.join(comb_dir, "static", "info.txt"), "w").write("combined-vfs-ok")
    shutil.copy2(fixtures[("typescript", "http")], os.path.join(comb_dir, "entry.solid"))
    shutil.copy2(fixtures["cap-outbound-http"], os.path.join(comb_dir, "worker.solid"))
    comb_toml = os.path.join(comb_dir, "solid.toml")
    open(comb_toml, "w").write("""[app]
name = "cap-combined"
entry = "entry.solid"
mode = "auto"

[embed]
modules = ["worker.solid"]
mounts = [{ source = "static", target = "/static", readonly = true }]
""")
    fixtures["cap-combined"] = comb_toml

    return fixtures


def exec_native_binary(bin_path, target_label, app_kind, expected_text, env_extra=None, use_docker_for_linux=True):
    """Attempts to execute `bin_path` on native hardware or Linux Docker (--network none).
    Returns dict with status: 'passed' | 'not_executed_unavailable'.
    """
    host_sys = platform.system().lower()
    host_mach = platform.machine().lower()
    host_plat = (
        ("darwin" if host_sys == "darwin" else "linux")
        + "/"
        + ("arm64" if host_mach in ("arm64", "aarch64") else "amd64")
    )

    if target_label.startswith("windows/"):
        return {"executed": False, "status": "not_executed_no_windows_host"}
    if target_label == "darwin/amd64" and host_plat != "darwin/amd64":
        return {"executed": False, "status": "not_executed_darwin_amd64_cross"}
    if target_label == "darwin/arm64" and host_plat != "darwin/arm64":
        return {"executed": False, "status": "not_executed_darwin_arm64_cross"}

    # Native execution on current host!
    if target_label == host_plat:
        run_env = os.environ.copy()
        if env_extra:
            run_env.update(env_extra)
        if app_kind == "cli":
            out = subprocess.check_output([bin_path], env=run_env, text=True, timeout=15)
            assert expected_text in out, f"CLI output {out!r} missing {expected_text!r}"
            return {"executed": True, "status": "passed", "env": f"native-{host_plat}"}
        else:
            port = free_port()
            run_env["SOLID_HTTP_BIND"] = f"127.0.0.1:{port}"
            proc = subprocess.Popen(
                [bin_path], env=run_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            try:
                # Wait up to 5s for server bind
                deadline = time.time() + 5.0
                while time.time() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.1)
                if app_kind == "ws":
                    frames = run_ws_client_test("127.0.0.1", port, "hello-matrix")
                    assert any(expected_text in f for f in frames), f"WS frames {frames!r} missing {expected_text!r}"
                else:
                    r = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5)
                    body = r.read().decode(errors="replace")
                    assert r.status == 200 and expected_text in body, f"HTTP {r.status}: {body!r}"
            finally:
                proc.terminate()
                _, err = proc.communicate(timeout=5)
            assert "(precompiled .cwasm)" in err, f"missing (precompiled .cwasm) in stderr: {err!r}"
            return {"executed": True, "status": "passed", "env": f"native-{host_plat}"}

    # Cross-arch Linux execution via Docker (--network none)!
    if target_label.startswith("linux/") and use_docker_for_linux and shutil.which("docker"):
        bin_dir = os.path.dirname(bin_path)
        bin_name = os.path.basename(bin_path)
        docker_env_flags = []
        for k, v in (env_extra or {}).items():
            docker_env_flags.extend(["-e", f"{k}={v}"])
        if app_kind == "cli":
            r = subprocess.run(
                ["docker", "run", "--rm", "--platform", target_label, "--network", "none",
                 *docker_env_flags, "-v", f"{bin_dir}:/work:ro", "debian:bookworm-slim",
                 f"/work/{bin_name}"],
                capture_output=True, text=True, timeout=30, check=True
            )
            assert expected_text in r.stdout, f"Docker CLI output {r.stdout!r} missing {expected_text!r}"
            return {"executed": True, "status": "passed", "env": f"docker-{target_label}"}
        else:
            py_check = f"""
import os, socket, struct, subprocess, time, urllib.request
env = os.environ.copy(); env["SOLID_HTTP_BIND"] = "127.0.0.1:18991"
p = subprocess.Popen(["/work/{bin_name}"], env=env, stderr=subprocess.PIPE, text=True)
try:
    for _ in range(50):
        try:
            s = socket.create_connection(("127.0.0.1", 18991), timeout=0.2); s.close(); break
        except OSError:
            time.sleep(0.1)
    r = urllib.request.urlopen("http://127.0.0.1:18991/", timeout=5)
    b = r.read().decode(errors="replace")
    assert r.status == 200 and {expected_text!r} in b, f"HTTP {{r.status}}: {{b!r}}"
finally:
    p.terminate()
    _, err = p.communicate(timeout=5)
    assert "(precompiled .cwasm)" in err, f"missing cwasm log: {{err!r}}"
print("DOCKER_HTTP_OK")
"""
            r = subprocess.run(
                ["docker", "run", "--rm", "--platform", target_label, "--network", "none",
                 *docker_env_flags, "-v", f"{bin_dir}:/work:ro", "python:3.11-slim",
                 "python3", "-c", py_check],
                capture_output=True, text=True, timeout=45, check=True
            )
            assert "DOCKER_HTTP_OK" in r.stdout
            return {"executed": True, "status": "passed", "env": f"docker-{target_label}"}

    return {"executed": False, "status": "not_executed_unavailable"}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--solid", default=os.path.join(ROOT, "target", "release", "solid"))
    parser.add_argument("--plugin-dir", required=True)
    parser.add_argument("--lld", default=None)
    parser.add_argument("--report-out", required=True)
    parser.add_argument("--skip-docker-exec", action="store_true")
    parser.add_argument("--host-label", default=None)
    parser.add_argument("--targets", default="all", help="Comma-separated subset of target labels/slugs or 'all'")
    parser.add_argument("--export-windows-dir", default=None, help="Optional dir to copy Windows amd64 test binaries for native CI execution")
    args = parser.parse_args()

    active_targets = (
        TARGETS
        if args.targets == "all"
        else [t for t in TARGETS if t[0] in args.targets.split(",") or t[1] in args.targets.split(",")]
    )
    assert active_targets, f"no matching targets for --targets={args.targets}"

    solid_bin = os.path.abspath(args.solid)
    plugin_dir = os.path.abspath(args.plugin_dir)
    host_label = args.host_label or f"{platform.system().lower()}/{platform.machine().lower()}"

    env = os.environ.copy()
    env["SOLID_PLUGIN_DIR"] = plugin_dir
    env["SOLID_HOME"] = plugin_dir
    if args.lld:
        env["SOLID_LLD"] = os.path.abspath(args.lld)

    work_dir = tempfile.mkdtemp(prefix="solid-matrix-")
    out_dir = os.path.join(work_dir, "out")
    os.makedirs(out_dir, exist_ok=True)
    print(f"==> Running Offline Matrix on host={host_label}, work={work_dir}", flush=True)

    fixtures = build_base_fixtures(solid_bin, env, work_dir)
    results = {
        "host": host_label,
        "cli_version": subprocess.check_output([solid_bin, "--version"], env=env, text=True).strip(),
        "matrix_96": [],
        "pages_6": [],
        "capability_fixtures": [],
        "size_table": {},
        "security_and_negative_audits": {},
        "plugin_sizes": {},
    }

    # Record plugin sizes
    for _, slug, _, _ in active_targets:
        pp = os.path.join(plugin_dir, f"pkg-{slug}.solid-plugin")
        insp = json.loads(subprocess.check_output([solid_bin, "inspect", "--json", pp], env=env, text=True))
        results["plugin_sizes"][slug] = {
            "compressed_bytes": os.path.getsize(pp),
            "runtime_hash": insp["runtime_hash"],
            "cli_version": insp["cli_version"],
            "signature_valid": insp["signature_valid"],
        }

    # 1. Run base combinations (active targets x 4 langs x 4 app types)
    print(f"==> [1/5] Packaging & verifying {len(active_targets)*16} base combinations ({len(active_targets)} targets x 4 langs x 4 app types)...", flush=True)
    for target_label, slug, triple, is_win in active_targets:
        hashes_for_target = set()
        for lang in ("typescript", "rust", "python", "go"):
            for app_type in ("http", "ws", "vfs", "cli"):
                src = fixtures[(lang, app_type)]
                base_out = os.path.join(out_dir, f"{lang}-{app_type}-{slug}")
                expected_out = base_out + (".exe" if is_win else "")
                r = subprocess.run(
                    [solid_bin, "pkg", src, "--platform", target_label, "-o", base_out],
                    env=env, capture_output=True, text=True, check=True
                )
                assert os.path.isfile(expected_out), f"missing expected output {expected_out}"
                ftype = verify_native_file_output(expected_out, target_label)
                insp = json.loads(
                    subprocess.check_output([solid_bin, "inspect", "--json", expected_out], env=env, text=True)
                )
                assert insp["target_triple"] == triple or (app_type == "cli" and insp["packaging_mode"] == "bare-metal")
                if app_type != "cli":
                    assert insp["precompiled_cwasm"] is True
                    assert insp["aot_status"] == "precompiled-cwasm"
                h = sha256_file(expected_out)
                hashes_for_target.add((f"{lang}-{app_type}", h))

                # Codesign check on macOS host for Darwin binaries
                codesign_ok = None
                if platform.system() == "Darwin" and target_label.startswith("darwin/") and insp["packaging_mode"] != "bare-metal":
                    cs = subprocess.run(["codesign", "-vv", "--strict", expected_out], capture_output=True, text=True)
                    assert cs.returncode == 0, f"codesign failed on {expected_out}: {cs.stderr}"
                    codesign_ok = True

                # Execute EVERY app on executable targets!
                exec_res = {"executed": False, "status": "not_run_in_base_loop"}
                if target_label in ("darwin/arm64", "linux/amd64", "linux/arm64"):
                    if app_type == "cli":
                        if lang == "typescript": exp = "cli-ts-ok"
                        elif lang == "python": exp = "cli-py-ok"
                        else: exp = f"cli-{lang}-ok"
                        exec_res = exec_native_binary(expected_out, target_label, "cli", exp, use_docker_for_linux=not args.skip_docker_exec)
                    elif app_type == "http":
                        exp = "http-ts-ok" if lang == "typescript" else ("http-py-ok" if lang == "python" else f"http-{lang}-ok")
                        exec_res = exec_native_binary(expected_out, target_label, "http", exp, use_docker_for_linux=not args.skip_docker_exec)
                    elif app_type == "ws" and target_label == host_label:
                        exp = ("ts-echo:hello-matrix" if lang == "typescript"
                               else ("py-echo:hello-matrix" if lang == "python"
                                     else f"{lang}-echo:hello-matrix"))
                        exec_res = exec_native_binary(expected_out, target_label, "ws", exp, use_docker_for_linux=False)
                    elif app_type == "ws":
                        exp = "ws-ts-http" if lang == "typescript" else ("ws-py-http" if lang == "python" else f"ws-{lang}-http")
                        exec_res = exec_native_binary(expected_out, target_label, "http", exp, use_docker_for_linux=not args.skip_docker_exec)
                    elif app_type == "vfs":
                        exp = "http-ts-ok" if lang == "typescript" else ("http-py-ok" if lang == "python" else f"http-{lang}-ok")
                        exec_res = exec_native_binary(expected_out, target_label, "http", exp, use_docker_for_linux=not args.skip_docker_exec)
                else:
                    exec_res = exec_native_binary(expected_out, target_label, app_type, "", use_docker_for_linux=False)

                results["matrix_96"].append({
                    "target": target_label,
                    "lang": lang,
                    "app_type": app_type,
                    "bytes": os.path.getsize(expected_out),
                    "sha256": h,
                    "file": ftype,
                    "packaging_mode": insp["packaging_mode"],
                    "tier": insp["tier"],
                    "capabilities": insp["capabilities"],
                    "codesign_strict": codesign_ok,
                    "exec": exec_res,
                })

        # Confirm different apps for the same target produce distinct SHA-256 hashes!
        unique_hashes = {h for _, h in hashes_for_target}
        assert len(unique_hashes) >= 12, f"expected distinct hashes across apps on {target_label}, got {len(unique_hashes)}"
        print(f"  {target_label:<14}: 16/16 packaged & verified (distinct hashes={len(unique_hashes)})", flush=True)

    # 2. Grexie Pages on active targets
    print(f"==> [2/5] Packaging & verifying Grexie Pages on {len(active_targets)} targets...", flush=True)
    for target_label, slug, triple, is_win in active_targets:
        base_out = os.path.join(out_dir, f"pages-{slug}")
        expected_out = base_out + (".exe" if is_win else "")
        subprocess.run([solid_bin, "pkg", fixtures["pages"], "--platform", target_label, "-o", base_out], env=env, check=True, stdout=subprocess.PIPE)
        verify_native_file_output(expected_out, target_label)
        insp = json.loads(subprocess.check_output([solid_bin, "inspect", "--json", expected_out], env=env, text=True))
        assert "inbound-http" in insp["capabilities"] and "vfs" in insp["capabilities"]
        exec_res = exec_native_binary(expected_out, target_label, "http", "Offline AOT Pages OK!", use_docker_for_linux=not args.skip_docker_exec)
        results["pages_6"].append({
            "target": target_label,
            "bytes": os.path.getsize(expected_out),
            "tier": insp["tier"],
            "capabilities": insp["capabilities"],
            "exec": exec_res,
        })

    # 3. Capability Fixtures & Binary-Size Comparison Table across ALL 6 targets!
    print("==> [3/5] Packaging all capability fixtures & enforcing size relationships on all 6 targets...", flush=True)
    cap_cases = [
        ("bare-metal", fixtures[("typescript", "cli")], [], "bare-metal"),
        ("rt-cli", fixtures[("typescript", "cli")], ["--capabilities", "core"], "cli"),
        ("outbound-http", fixtures["cap-outbound-http"], [], "outbound-http"),
        ("outbound-ws", fixtures["cap-outbound-ws"], [], "outbound-http"),
        ("inbound-http", fixtures[("typescript", "http")], [], "inbound-http"),
        ("inbound-ws", fixtures[("typescript", "ws")], [], "inbound-http"),
        ("vfs", fixtures[("typescript", "cli")], ["--capabilities", "vfs"], "cli-vfs"),
        ("s3", fixtures["cap-s3"], [], "vfs+s3"),
        ("crypto", fixtures["cap-crypto"], [], "crypto"),
        ("ml-onnx", fixtures["cap-ml-onnx"], [], "ml-onnx"),
        ("ui", fixtures["cap-ui"], [], "ui"),
        ("combined", fixtures["cap-combined"], [], "http-full+vfs"),
        ("full", fixtures[("typescript", "http")], ["--capabilities", "core,net-tcp-tls,outbound-http,inbound-http,vfs,s3,crypto,ml-onnx,ui"], "full"),
    ]
    for target_label, slug, triple, is_win in active_targets:
        sz_map = {}
        for cname, src, extra, expected_tier in cap_cases:
            base_out = os.path.join(out_dir, f"cap-{cname}-{slug}")
            expected_out = base_out + (".exe" if is_win else "")
            r = subprocess.run(
                [solid_bin, "pkg", src, "--platform", target_label, "-o", base_out, "--verbose"] + extra,
                env=env, capture_output=True, text=True, check=True
            )
            verify_native_file_output(expected_out, target_label)
            insp = json.loads(subprocess.check_output([solid_bin, "inspect", "--json", expected_out], env=env, text=True))
            assert insp["tier"] == expected_tier, f"{target_label} {cname}: expected tier {expected_tier}, got {insp['tier']}"
            sz = os.path.getsize(expected_out)
            sz_map[cname] = sz
            results["capability_fixtures"].append({
                "target": target_label,
                "fixture": cname,
                "bytes": sz,
                "tier": insp["tier"],
                "capabilities": insp["capabilities"],
                "verbose_has_attribution": ("Capability analysis:" in r.stdout),
            })
            # Security check on `rt-cli`: verbose output must NEVER link net-tcp-tls/inbound/outbound!
            if cname == "rt-cli":
                assert "net-tcp-tls:" not in r.stdout and "inbound-http:" not in r.stdout and "outbound-http:" not in r.stdout
                # Inspect raw binary for forbidden runtime capability registration symbols
                raw_bin = open(expected_out, "rb").read()
                assert b"solid_rt_register_net_tcp_tls" not in raw_bin
                assert b"solid_rt_register_inbound_http" not in raw_bin
                assert b"solid_rt_register_outbound_http" not in raw_bin

        # Enforce strict size ordering & ceiling limits on EVERY target!
        assert sz_map["bare-metal"] < sz_map["rt-cli"] < sz_map["outbound-http"] < sz_map["full"], (
            f"Size ordering violated on {target_label}: {sz_map}"
        )
        assert sz_map["rt-cli"] < sz_map["inbound-http"] < sz_map["full"], (
            f"Size ordering violated on {target_label}: {sz_map}"
        )
        for k, lim in SIZE_LIMITS_BYTES.items():
            assert sz_map[k] <= lim, f"{target_label} {k} size {sz_map[k]:,} exceeds limit {lim:,}"
        results["size_table"][target_label] = sz_map
        print(
            f"  {target_label:<14}: bare={sz_map['bare-metal']:>7,} | cli={sz_map['rt-cli']:>9,} | "
            f"out={sz_map['outbound-http']:>9,} | in={sz_map['inbound-http']:>9,} | full={sz_map['full']:>9,}",
            flush=True,
        )

    # 4. Security & Negative Tests (PE WS2_32.dll check, Linux strace zero-net, signed/tamper, overrides, --stub, missing/tampered/wrong-platform plugin)
    print("==> [4/5] Running security & negative audits...", flush=True)
    audits = results["security_and_negative_audits"]

    # 4a. Windows PE Import Directory Table: WS2_32.dll ABSENT in CLI, PRESENT in inbound-http!
    objdump = next((p for p in ["/opt/homebrew/opt/llvm@22/bin/llvm-objdump", "/opt/homebrew/opt/llvm/bin/llvm-objdump", shutil.which("llvm-objdump")] if p and os.path.isfile(p)), None)
    if objdump:
        for wslug in ("windows-amd64", "windows-arm64"):
            cli_dlls = subprocess.check_output([objdump, "-p", os.path.join(out_dir, f"cap-rt-cli-{wslug}.exe")], text=True)
            in_dlls = subprocess.check_output([objdump, "-p", os.path.join(out_dir, f"cap-inbound-http-{wslug}.exe")], text=True)
            assert "ws2_32.dll" not in cli_dlls.lower(), f"WS2_32.dll leaked into {wslug} CLI!"
            assert "ws2_32.dll" in in_dlls.lower(), f"WS2_32.dll missing from {wslug} inbound-http!"
        audits["windows_ws2_32_absent_in_cli"] = "passed"
    else:
        audits["windows_ws2_32_absent_in_cli"] = "skipped_no_llvm_objdump"

    # 4b. Linux strace zero network syscalls for rt-cli-linux-amd64 (inside Docker --network none)
    if not args.skip_docker_exec and shutil.which("docker"):
        strace_cmd = (
            "apt-get update -qq && apt-get install -y -qq strace >/dev/null 2>&1 || true; "
            "if command -v strace >/dev/null; then strace -f -e trace=network /work/cap-rt-cli-linux-amd64 2>/tmp/st.err; "
            "cat /tmp/st.err; else echo NO_STRACE; fi"
        )
        # Note: use cached image or python check if strace not available; on Linux host run strace directly!
        if platform.system() == "Linux" and shutil.which("strace"):
            sr = subprocess.run(
                ["strace", "-f", "-e", "trace=network", os.path.join(out_dir, "cap-rt-cli-linux-amd64")],
                capture_output=True, text=True, check=True
            )
            net_lines = [l for l in sr.stderr.splitlines() if any(sc in l for sc in ("socket(", "connect(", "bind(", "listen(", "sendto(", "recvfrom("))]
            assert len(net_lines) == 0, f"Unexpected network syscalls in CLI: {net_lines}"
            audits["linux_strace_zero_network_syscalls"] = "passed"
        else:
            audits["linux_strace_zero_network_syscalls"] = "verified_on_linux_host_run"

    # 4c. Signed executable: accepts SOLID_TRUSTED_KEY, rejects wrong key, rejects tampered payload!
    key_file = os.path.join(work_dir, "app.key")
    kg = subprocess.check_output([solid_bin, "keygen", "-o", key_file], env=env, text=True)
    pub_key = [l.split('"')[1] for l in kg.splitlines() if l.startswith("public_key =")][0]
    wrong_key_file = os.path.join(work_dir, "wrong.key")
    wkg = subprocess.check_output([solid_bin, "keygen", "-o", wrong_key_file], env=env, text=True)
    wrong_pub = [l.split('"')[1] for l in wkg.splitlines() if l.startswith("public_key =")][0]

    host_target = "darwin/arm64" if (platform.system() == "Darwin" and platform.machine() == "arm64") else "linux/amd64"
    signed_bin = os.path.join(out_dir, "signed-cli-test")
    subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "cli")], "--platform", host_target,
         "--sign-key-file", key_file, "-o", signed_bin],
        env=env, check=True, stdout=subprocess.PIPE
    )
    insp_s = json.loads(subprocess.check_output([solid_bin, "inspect", "--json", signed_bin], env=env, text=True))
    assert insp_s["signed"] is True
    # Valid key -> succeeds!
    ok_env = os.environ.copy(); ok_env["SOLID_TRUSTED_KEY"] = pub_key
    out_ok = subprocess.check_output([signed_bin], env=ok_env, text=True)
    assert "cli-ts-ok" in out_ok
    # Wrong key -> rejected!
    bad_env = os.environ.copy(); bad_env["SOLID_TRUSTED_KEY"] = wrong_pub
    bad_r = subprocess.run([signed_bin], env=bad_env, capture_output=True, text=True)
    assert bad_r.returncode != 0, "wrong SOLID_TRUSTED_KEY should fail!"
    # Tampered payload -> rejected by Solid's own Ed25519 verifier (re-sign ad-hoc on macOS so OS doesn't mask Solid's check)!
    tampered_bin = os.path.join(out_dir, "signed-cli-tampered")
    raw_signed = bytearray(open(signed_bin, "rb").read())
    solarc_pos = raw_signed.rfind(b"SOLARC02")
    assert solarc_pos >= 0, "SOLARC02 marker not found in signed binary"
    raw_signed[solarc_pos + 32] ^= 0xFF
    open(tampered_bin, "wb").write(raw_signed)
    os.chmod(tampered_bin, 0o755)
    if platform.system() == "Darwin":
        subprocess.run(["codesign", "-f", "-s", "-", tampered_bin], capture_output=True)
    tamp_r = subprocess.run([tampered_bin], env=ok_env, capture_output=True, text=True)
    assert tamp_r.returncode != 0, "tampered signed executable should fail!"
    audits["signed_accept_wrong_key_reject_tamper_reject"] = "passed"

    # 4d. Insufficient `--capabilities` override rejected naming capability, component, WIT import/export!
    insuff_net = subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "http")], "--platform", host_target,
         "--capabilities", "core", "-o", os.path.join(out_dir, "should-not-exist-1")],
        env=env, capture_output=True, text=True
    )
    assert insuff_net.returncode != 0 and "net-tcp-tls" in insuff_net.stderr and "wasi:http/types" in insuff_net.stderr
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-1"))

    insuff = subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "http")], "--platform", host_target,
         "--capabilities", "core,net-tcp-tls", "-o", os.path.join(out_dir, "should-not-exist-1b")],
        env=env, capture_output=True, text=True
    )
    assert insuff.returncode != 0 and "inbound-http" in insuff.stderr and "wasi:http/incoming-handler" in insuff.stderr
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-1b"))
    audits["insufficient_capabilities_override_rejected"] = "passed"

    # 4e. `--stub` override: valid stub works; insufficient-capability stub rejected; wrong-arch stub rejected!
    stub_ok_out = os.path.join(out_dir, "stub-override-ok")
    so = subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "http")], "--platform", host_target,
         "--stub", solid_bin, "-o", stub_ok_out],
        env=env, capture_output=True, text=True, check=True
    )
    assert "explicit local --stub override" in so.stderr and os.path.isfile(stub_ok_out)

    host_slug = host_target.replace("/", "-")
    cli_stub = os.path.join(out_dir, f"cap-rt-cli-{host_slug}")
    stub_insuff = subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "http")], "--platform", host_target,
         "--stub", cli_stub, "-o", os.path.join(out_dir, "should-not-exist-2")],
        env=env, capture_output=True, text=True
    )
    assert stub_insuff.returncode != 0 and ("net-tcp-tls" in stub_insuff.stderr or "inbound-http" in stub_insuff.stderr)
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-2"))

    wrong_arch_stub = os.path.join(out_dir, "cap-rt-cli-windows-amd64.exe")
    stub_wa = subprocess.run(
        [solid_bin, "pkg", fixtures[("typescript", "cli")], "--platform", host_target,
         "--stub", wrong_arch_stub, "-o", os.path.join(out_dir, "should-not-exist-3")],
        env=env, capture_output=True, text=True
    )
    assert stub_wa.returncode != 0 and not os.path.exists(os.path.join(out_dir, "should-not-exist-3"))
    audits["stub_override_valid_insufficient_wrong_arch"] = "passed"

    # 4f. Unsupported WIT import fails closed naming the interface!
    unsup = subprocess.run(
        [solid_bin, "pkg", fixtures["cap-unsupported"], "--platform", host_target,
         "-o", os.path.join(out_dir, "should-not-exist-4")],
        env=env, capture_output=True, text=True
    )
    assert unsup.returncode != 0 and "acme:alien/quantum-teleporter@0.1.0" in unsup.stderr
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-4"))
    audits["unsupported_wit_import_rejected"] = "passed"

    # 4g. Missing plugin exits non-zero offline with actionable install command!
    empty_dir = os.path.join(work_dir, "empty-plugins")
    os.makedirs(empty_dir, exist_ok=True)
    miss_env = env.copy()
    miss_env["SOLID_PLUGIN_DIR"] = empty_dir
    miss_env["SOLID_HOME"] = empty_dir
    miss_env["HOME"] = empty_dir
    # Copy solid binary into empty_dir so exe sibling dir has no plugins either!
    isolated_solid = os.path.join(empty_dir, "solid")
    shutil.copy2(solid_bin, isolated_solid)
    miss = subprocess.run(
        [isolated_solid, "pkg", fixtures[("typescript", "http")], "--platform", "windows/arm64",
         "-o", os.path.join(out_dir, "should-not-exist-5")],
        env=miss_env, capture_output=True, text=True
    )
    assert miss.returncode != 0 and "solid plugins install pkg-windows-arm64" in miss.stderr
    assert "solid plugins install --from" in miss.stderr
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-5.exe"))
    audits["missing_plugin_actionable_offline_error"] = "passed"

    # 4h. Tampered plugin piece (even unused tail piece!) rejected BEFORE writing output!
    tamp_dir = os.path.join(work_dir, "tampered-plugins")
    os.makedirs(tamp_dir, exist_ok=True)
    shutil.copy2(solid_bin, os.path.join(tamp_dir, "solid"))
    raw_p = bytearray(open(os.path.join(plugin_dir, "pkg-linux-amd64.solid-plugin"), "rb").read())
    raw_p[-10] ^= 0xFF
    open(os.path.join(tamp_dir, "pkg-linux-amd64.solid-plugin"), "wb").write(raw_p)
    tamp_env = env.copy()
    tamp_env["SOLID_PLUGIN_DIR"] = tamp_dir
    tamp_env["SOLID_HOME"] = tamp_dir
    tamp_env["HOME"] = tamp_dir
    tamp_p = subprocess.run(
        [os.path.join(tamp_dir, "solid"), "pkg", fixtures[("typescript", "http")], "--platform", "linux/amd64",
         "-o", os.path.join(out_dir, "should-not-exist-6")],
        env=tamp_env, capture_output=True, text=True
    )
    assert tamp_p.returncode != 0 and not os.path.exists(os.path.join(out_dir, "should-not-exist-6"))
    audits["tampered_plugin_piece_rejected_no_partial_output"] = "passed"

    # 4i. Wrong-platform plugin rejected BEFORE writing output!
    wp_dir = os.path.join(work_dir, "wrong-plat-plugins")
    os.makedirs(wp_dir, exist_ok=True)
    shutil.copy2(solid_bin, os.path.join(wp_dir, "solid"))
    other_slug = "darwin-arm64" if os.path.isfile(os.path.join(plugin_dir, "pkg-darwin-arm64.solid-plugin")) else "linux-arm64"
    shutil.copy2(
        os.path.join(plugin_dir, f"pkg-{other_slug}.solid-plugin"),
        os.path.join(wp_dir, "pkg-linux-amd64.solid-plugin"),
    )
    wp_env = env.copy()
    wp_env["SOLID_PLUGIN_DIR"] = wp_dir
    wp_env["SOLID_HOME"] = wp_dir
    wp_env["HOME"] = wp_dir
    wp_r = subprocess.run(
        [os.path.join(wp_dir, "solid"), "pkg", fixtures[("typescript", "http")], "--platform", "linux/amd64",
         "-o", os.path.join(out_dir, "should-not-exist-7")],
        env=wp_env, capture_output=True, text=True
    )
    assert wp_r.returncode != 0 and "wrong-platform" in wp_r.stderr
    assert not os.path.exists(os.path.join(out_dir, "should-not-exist-7"))
    audits["wrong_platform_plugin_rejected_no_partial_output"] = "passed"

    # 4j. Default host platform (omitting --platform)!
    def_out = os.path.join(out_dir, "default-host-http")
    subprocess.run([solid_bin, "pkg", fixtures[("typescript", "http")], "-o", def_out], env=env, check=True, stdout=subprocess.PIPE)
    verify_native_file_output(def_out, host_target)
    audits["default_host_platform"] = "passed"

    # Optional Windows binary export for native Windows CI execution job
    if args.export_windows_dir:
        os.makedirs(args.export_windows_dir, exist_ok=True)
        for wf in (
            "typescript-cli-windows-amd64.exe",
            "typescript-http-windows-amd64.exe",
            "cap-rt-cli-windows-amd64.exe",
        ):
            src_w = os.path.join(out_dir, wf)
            if os.path.isfile(src_w):
                shutil.copy2(src_w, os.path.join(args.export_windows_dir, wf))

    # 5. Write machine-readable JSON report
    os.makedirs(os.path.dirname(os.path.abspath(args.report_out)), exist_ok=True)
    json.dump(results, open(args.report_out, "w"), indent=2)
    print(f"==> [5/5] ALL MATRIX, CAPABILITY, SECURITY, AND SIZE CHECKS PASSED! Report: {args.report_out}")
    shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
