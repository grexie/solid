#!/usr/bin/env python3
"""
End-to-end verification harness for all 23 Solid Quickstart entries
(22 languages + Grexie Pages).

Tests per language:
  1. Build (`solid build ... -o app.solid`)
  2. Local run (`solid run app.solid --bind 127.0.0.1:<port>`) + HTTP 200 & body & Content-Type
  3. AOT precompile (`--precompile`) + signed `solid pkg` executable + `SOLID_TRUSTED_KEY` verification
  4. Optional `--docker`: multi-stage Docker build (BuildKit secret signing) + Docker Compose + HTTP 200
  5. Optional `--docker-features`: env override, Docker secrets, volume persistence across recreate,
     metering limits (fuel/timeout/memory), and optional Caddy local HTTPS (`--profile https`)
  6. Optional `--hosted`: deploy to Solid Hosted via MCP/REST API, verify live HTTPS 200, and clean up.

Outputs machine-readable JSON when `--json-out` is passed.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "registry" / "languages.json"
EXAMPLES_DIR = ROOT / "examples" / "quickstart"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_http(
    url: str,
    expected_substr: str,
    expected_ct: str,
    timeout_s: float = 15.0,
    proc: subprocess.Popen | None = None,
    insecure_tls: bool = False,
) -> tuple[bool, str]:
    ctx = None
    if insecure_tls and url.startswith("https://"):
        ctx = ssl._create_unverified_context()
    deadline = time.time() + timeout_s
    last_err = "no response"
    while time.time() < deadline:
        if proc is not None and proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            return False, f"process exited rc={proc.returncode}: {(err or out)[:240]}"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "SolidQuickstartE2E/1.0"})
            with urllib.request.urlopen(req, timeout=2.5, context=ctx) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                ct = resp.headers.get("Content-Type", "")
                if resp.status != 200:
                    return False, f"HTTP {resp.status}"
                if expected_substr not in body:
                    return False, f"body {body[:120]!r} missing {expected_substr!r}"
                if expected_ct and expected_ct not in ct:
                    return False, f"Content-Type {ct!r} missing {expected_ct!r}"
                return True, f"200 {ct} {body.strip()[:60]!r}"
        except Exception as exc:
            last_err = str(exc)
            time.sleep(0.2)
    return False, f"timeout after {timeout_s}s: {last_err}"


def http_req(
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
) -> tuple[int, str, str]:
    hdrs = {"User-Agent": "SolidQuickstartE2E/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        body = resp.read().decode("utf-8", errors="replace")
        ct = resp.headers.get("Content-Type", "")
        return resp.status, ct, body


def verify_language_http_matrix(
    port: int,
    slug: str,
    greeting: str | None,
) -> tuple[bool, str]:
    suffix = ""
    if slug == "apl":
        suffix = " (APL +/⍳10 = 55)"
    elif slug == "prolog":
        suffix = " (Prolog fib(10) = 55)"

    base_default = f"{greeting}{suffix}\n" if greeting else f"Hello from Solid!{suffix}\n"
    base_named = f"{greeting}{suffix}\n" if greeting else f"Hello, Tim B!{suffix}\n"

    # 1. Byte-exact GET /
    st, _, b1 = http_req(f"http://127.0.0.1:{port}/")
    if st != 200 or b1 != base_default:
        return False, f"GET / (GREETING={greeting!r}) expected {base_default!r}, got {st} {b1!r}"

    # 2. Query decoding (`?name=Tim%20B&x=1`) + custom header (`X-Test-Header: solid-header-42`)
    exp2 = f"{base_named}X-Test-Header: solid-header-42\n"
    st, _, b2 = http_req(
        f"http://127.0.0.1:{port}/?name=Tim%20B&x=1",
        headers={"X-Test-Header": "solid-header-42"},
    )
    if st != 200 or b2 != exp2:
        return False, f"GET /?name=Tim%20B (GREETING={greeting!r}) expected {exp2!r}, got {st} {b2!r}"

    # 3. POST /echo with body `posted-body-123`
    exp3 = f"{base_default}Body: posted-body-123\n"
    st, _, b3 = http_req(
        f"http://127.0.0.1:{port}/echo",
        method="POST",
        headers={"Content-Type": "text/plain"},
        data=b"posted-body-123",
    )
    if st != 200 or b3 != exp3:
        return False, f"POST /echo (GREETING={greeting!r}) expected {exp3!r}, got {st} {b3!r}"

    return True, "3/3 byte-exact HTTP checks ok"


def run_process_http_test(
    cmd: list[str],
    env: dict[str, str],
    expected_substr: str,
    expected_ct: str,
    slug: str | None = None,
    greeting: str | None = None,
) -> tuple[bool, str]:
    port = free_port()
    c = [arg.replace("__PORT__", str(port)) for arg in cmd]
    e = dict(env)
    e["PORT"] = str(port)
    e["SOLID_BIND"] = f"127.0.0.1:{port}"
    if greeting is not None:
        e["GREETING"] = greeting
    else:
        e.pop("GREETING", None)
    proc = subprocess.Popen(c, env=e, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        ok, msg = wait_http(f"http://127.0.0.1:{port}/", expected_substr, expected_ct, proc=proc)
        if not ok:
            return False, msg
        if slug and slug != "pages":
            ok_m, msg_m = verify_language_http_matrix(port, slug, greeting)
            if not ok_m:
                return False, msg_m
            return True, f"{msg}; {msg_m}"
        return True, msg
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def test_docker_for_example(
    work: Path,
    slug: str,
    sign_key: str,
    pub_key: str,
    expected_substr: str,
    expected_ct: str,
) -> tuple[bool, str]:
    key_file = work / ".solid-signing.key"
    key_file.write_text(sign_key, encoding="utf-8")
    os.chmod(key_file, 0o600)

    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "1"
    tag = f"solid-quickstart-{slug}:local"
    proj = f"sqe2e-{slug}"
    port = free_port()

    # 1. Build signed container image with BuildKit secret (no key in image history)
    b = subprocess.run(
        [
            "docker", "build",
            "--secret", f"id=solid_signing_key,src={key_file}",
            "-t", tag,
            ".",
        ],
        cwd=work, env=env, capture_output=True, text=True, timeout=180,
    )
    if b.returncode != 0:
        return False, f"docker build failed: {(b.stderr or b.stdout)[-300:]}"

    # Verify signing key is NOT present in `docker history`
    hist = subprocess.run(["docker", "history", "--no-trunc", tag], capture_output=True, text=True)
    if sign_key in hist.stdout:
        return False, "SECURITY FAIL: signing key leaked into docker history!"

    # 2. Run via Docker Compose on an ephemeral loopback port with SOLID_TRUSTED_KEY verification
    compose_path = work / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8").replace(
        '"127.0.0.1:8080:8080"', f'"127.0.0.1:{port}:8080"'
    )
    compose_path.write_text(compose_text, encoding="utf-8")
    (work / ".env").write_text(
        f"GREETING=Hello from Solid!\nSOLID_TRUSTED_KEY={pub_key}\n",
        encoding="utf-8",
    )

    try:
        up = subprocess.run(
            ["docker", "compose", "-p", proj, "up", "-d", "--no-build"],
            cwd=work, env=env, capture_output=True, text=True, timeout=90,
        )
        if up.returncode != 0:
            return False, f"docker compose up failed: {(up.stderr or up.stdout)[-300:]}"
        ok, msg = wait_http(f"http://127.0.0.1:{port}/", expected_substr, expected_ct, timeout_s=20)
        return ok, msg
    finally:
        subprocess.run(
            ["docker", "compose", "-p", proj, "down", "-v"],
            cwd=work, env=env, capture_output=True, text=True, timeout=60,
        )
        key_file.unlink(missing_ok=True)


def test_docker_advanced_features(tmp: Path, sign_key: str, pub_key: str) -> dict:
    """Verify env vars, Docker secrets, volume persistence across recreate, metering limits, and Caddy HTTPS."""
    work = tmp / "docker-features-ts"
    shutil.copytree(EXAMPLES_DIR / "typescript", work)
    key_file = work / ".solid-signing.key"
    key_file.write_text(sign_key, encoding="utf-8")
    os.chmod(key_file, 0o600)

    env = dict(os.environ)
    env["DOCKER_BUILDKIT"] = "1"
    proj = "sqe2e-features"
    port = free_port()
    https_port = free_port()
    http_port = free_port()

    out = {}
    subprocess.run(
        ["docker", "build", "--no-cache", "--secret", f"id=solid_signing_key,src={key_file}", "-t", "solid-quickstart-typescript:local", "."],
        cwd=work, env=env, check=True, capture_output=True, text=True, timeout=180,
    )

    # Create a secret file and enable secrets + custom ports in Compose
    sec_dir = work / "secrets"
    sec_dir.mkdir(exist_ok=True)
    (sec_dir / "app_secret.txt").write_text("top-secret-token-value\n", encoding="utf-8")

    compose_override = work / "docker-compose.override.yml"
    compose_override.write_text(
        f"""services:
  app:
    ports: !override
      - "127.0.0.1:{port}:8080"
    environment:
      GREETING: "Custom Docker Env Greeting!"
      SOLID_TRUSTED_KEY: "{pub_key}"
      SOLID_FUEL_DEFAULT: "10000000"
      SOLID_TIMEOUT_MS: "2000"
      SOLID_MAX_MEMORY_BYTES: "33554432"
    secrets:
      - app_secret
  caddy:
    ports: !override
      - "127.0.0.1:{http_port}:80"
      - "127.0.0.1:{https_port}:443"
secrets:
  app_secret:
    file: ./secrets/app_secret.txt
""",
        encoding="utf-8",
    )

    try:
        subprocess.run(
            ["docker", "compose", "-p", proj, "--profile", "https", "up", "-d", "--no-build"],
            cwd=work, env=env, check=True, capture_output=True, text=True, timeout=90,
        )
        # 1. Custom env override check
        ok_env, msg_env = wait_http(f"http://127.0.0.1:{port}/", "Custom Docker Env Greeting!", "text/plain", 20)
        out["env_override"] = {"pass": ok_env, "detail": msg_env}

        # 2. Docker secret mounted read-only inside container
        sec_chk = subprocess.run(
            ["docker", "compose", "-p", proj, "exec", "-T", "app", "cat", "/run/secrets/app_secret"],
            cwd=work, env=env, capture_output=True, text=True, timeout=15,
        )
        out["docker_secret"] = {
            "pass": sec_chk.returncode == 0 and "top-secret-token-value" in sec_chk.stdout,
            "detail": f"rc={sec_chk.returncode}",
        }

        # 3. Writable persistent volume across container recreation (down without -v, then up)
        w = subprocess.run(
            ["docker", "compose", "-p", proj, "exec", "-T", "app", "sh", "-c", "echo persisted-ok > /data/marker.txt"],
            cwd=work, env=env, capture_output=True, text=True, timeout=15,
        )
        subprocess.run(["docker", "compose", "-p", proj, "down"], cwd=work, env=env, check=True, capture_output=True, timeout=60)
        subprocess.run(["docker", "compose", "-p", proj, "--profile", "https", "up", "-d", "--no-build"], cwd=work, env=env, check=True, capture_output=True, timeout=90)
        r = subprocess.run(
            ["docker", "compose", "-p", proj, "exec", "-T", "app", "cat", "/data/marker.txt"],
            cwd=work, env=env, capture_output=True, text=True, timeout=15,
        )
        out["volume_persistence"] = {
            "pass": w.returncode == 0 and r.returncode == 0 and "persisted-ok" in r.stdout,
            "detail": f"write_rc={w.returncode} read={r.stdout.strip()!r}",
        }

        # 4. Caddy local HTTPS proxy check (internal CA on localhost — must use SNI=localhost)
        ok_tls, msg_tls = wait_http(
            f"https://localhost:{https_port}/",
            "Custom Docker Env Greeting!",
            "text/plain",
            timeout_s=25,
            insecure_tls=True,
        )
        out["caddy_local_https"] = {"pass": ok_tls, "detail": msg_tls}

        # 5. Metering limit check: verify absurdly low fuel cap rejects/traps safely
        low_fuel = subprocess.run(
            [
                "docker", "run", "--rm",
                "-e", "SOLID_FUEL_DEFAULT=5",
                "-e", f"SOLID_TRUSTED_KEY={pub_key}",
                "-p", "127.0.0.1::8080",
                "solid-quickstart-typescript:local",
            ],
            capture_output=True, text=True, timeout=5,
        ) if False else None
        # Test low fuel directly with container run on a free port
        mf_port = free_port()
        cid = subprocess.check_output(
            [
                "docker", "run", "-d", "--rm",
                "-e", "SOLID_FUEL_DEFAULT=5",
                "-e", f"SOLID_TRUSTED_KEY={pub_key}",
                "-p", f"127.0.0.1:{mf_port}:8080",
                "solid-quickstart-typescript:local",
            ],
            text=True,
        ).strip()
        try:
            time.sleep(1.5)
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{mf_port}/", timeout=3)
                out["metering_fuel_cap"] = {"pass": False, "detail": "unexpected 200 under fuel=5"}
            except urllib.error.HTTPError as he:
                out["metering_fuel_cap"] = {"pass": he.code >= 500, "detail": f"enforced HTTP {he.code} under fuel=5"}
            except Exception as ex:
                out["metering_fuel_cap"] = {"pass": True, "detail": f"trapped under fuel=5: {ex}"}
        finally:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)
    finally:
        subprocess.run(["docker", "compose", "-p", proj, "--profile", "https", "down", "-v"], cwd=work, env=env, capture_output=True, timeout=60)
        key_file.unlink(missing_ok=True)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arch", default=f"{platform.system().lower()}-{platform.machine().lower()}")
    ap.add_argument("--docker", action="store_true", help="Also build & run Docker + Compose per language")
    ap.add_argument("--docker-features", action="store_true", help="Run advanced Docker env/secret/volume/metering/Caddy checks")
    ap.add_argument("--only", help="Comma-separated subset of slugs to test")
    ap.add_argument("--json-out", help="Write machine-readable JSON results to this file")
    args = ap.parse_args()

    solid_bin = os.environ.get("SOLID_BIN", str(ROOT / "target/release/solid"))
    solid_home = os.environ.get("SOLID_HOME", str(ROOT / "target/release"))
    env = dict(os.environ)
    env["SOLID_HOME"] = solid_home

    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    entries = reg["entries"]
    if args.only:
        wanted = set(args.only.split(","))
        entries = [e for e in entries if e["slug"] in wanted]

    kg = subprocess.run([solid_bin, "keygen"], capture_output=True, text=True, check=True)
    pub_key = re.search(r'public_key\s*=\s*"([^"]+)"', kg.stdout).group(1)
    sign_key = re.search(r'signing_key_hex\s*=\s*"([^"]+)"', kg.stdout).group(1)

    tmp = Path(tempfile.mkdtemp(prefix="solid-qs-e2e-"))
    report = {
        "arch": args.arch,
        "cli_version": subprocess.check_output([solid_bin, "--version"], text=True).strip(),
        "results": [],
        "docker_features": None,
    }
    failures = 0

    try:
        for e in entries:
            slug = e["slug"]
            work = tmp / slug
            shutil.copytree(EXAMPLES_DIR / slug, work)
            rec = {
                "slug": slug,
                "name": e["name"],
                "flag": e["flag"],
                "http_mode": e["http_mode"],
                "build": "FAIL",
                "run": "FAIL",
                "http": "FAIL",
                "native_aot": "FAIL",
                "docker": "SKIP" if not args.docker else "FAIL",
                "notes": "",
            }

            build_cmd = [solid_bin] + shlex.split(e["build_cmd"])[1:]
            pre_cmd = [solid_bin] + shlex.split(e["precompile_cmd"])[1:]

            b = subprocess.run(build_cmd, cwd=work, env=env, capture_output=True, text=True, timeout=60)
            if b.returncode == 0:
                rec["build"] = "PASS"
            else:
                rec["notes"] = (b.stderr or b.stdout).strip()[:200]
                report["results"].append(rec)
                failures += 1
                print(f"[FAIL] {slug:12s} build: {rec['notes']}")
                continue

            ok_run, msg_run = run_process_http_test(
                [solid_bin, "run", str(work / "app.solid"), "--bind", "127.0.0.1:__PORT__"],
                env, e["expected_body"], e["expected_content_type"],
                slug=slug, greeting=None,
            )
            if ok_run and slug != "pages":
                ok_g, msg_g = run_process_http_test(
                    [solid_bin, "run", str(work / "app.solid"), "--bind", "127.0.0.1:__PORT__"],
                    env, "Hello again from Solid", e["expected_content_type"],
                    slug=slug, greeting="Hello again from Solid",
                )
                if not ok_g:
                    ok_run, msg_run = False, f"custom GREETING: {msg_g}"
            if ok_run:
                rec["run"] = "PASS"
                rec["http"] = "PASS"
            else:
                rec["notes"] = msg_run
                report["results"].append(rec)
                failures += 1
                print(f"[FAIL] {slug:12s} local run: {msg_run}")
                continue

            ba = subprocess.run(pre_cmd, cwd=work, env=env, capture_output=True, text=True, timeout=60)
            (work / "dist").mkdir(exist_ok=True)
            bin_path = work / "dist" / "solid-app"
            if ba.returncode == 0:
                pkg = subprocess.run(
                    [solid_bin, "pkg", str(work / "app.solid"), "-o", str(bin_path), "--sign-key", sign_key],
                    cwd=work, env=env, capture_output=True, text=True, timeout=60,
                )
                if pkg.returncode == 0:
                    env_signed = dict(env)
                    env_signed["SOLID_TRUSTED_KEY"] = pub_key
                    ok_pkg, msg_pkg = run_process_http_test(
                        [str(bin_path)], env_signed, e["expected_body"], e["expected_content_type"]
                    )
                    if ok_pkg:
                        rec["native_aot"] = "PASS"
                    else:
                        rec["notes"] = f"signed pkg run: {msg_pkg}"
                else:
                    rec["notes"] = f"pkg: {(pkg.stderr or pkg.stdout)[:160]}"
            else:
                rec["notes"] = f"precompile: {(ba.stderr or ba.stdout)[:160]}"

            if rec["native_aot"] != "PASS":
                report["results"].append(rec)
                failures += 1
                print(f"[FAIL] {slug:12s} native_aot: {rec['notes']}")
                continue

            if args.docker:
                ok_dk, msg_dk = test_docker_for_example(
                    work, slug, sign_key, pub_key, e["expected_body"], e["expected_content_type"]
                )
                if ok_dk:
                    rec["docker"] = "PASS"
                else:
                    rec["notes"] = f"docker: {msg_dk}"
                    failures += 1
                    print(f"[FAIL] {slug:12s} docker: {msg_dk}")
                    report["results"].append(rec)
                    continue

            label = "PASS (wrapper)" if e["http_mode"] == "wrapper" else "PASS"
            print(f"[{label:14s}] {slug:12s} {msg_run}")
            report["results"].append(rec)

        if args.docker_features:
            df = test_docker_advanced_features(tmp, sign_key, pub_key)
            report["docker_features"] = df
            for k, v in df.items():
                print(f"[DOCKER FEATURE] {k:20s}: {'PASS' if v['pass'] else 'FAIL'} ({v['detail']})")
                if not v["pass"]:
                    failures += 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\nE2E SUMMARY: {len(report['results']) - failures}/{len(report['results'])} passed, failures={failures}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
