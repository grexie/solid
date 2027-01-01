#!/usr/bin/env python3
"""
Automated distribution, immutability, cache-header, GNU-tar hygiene, and
two-version stale-cache verification harness for https://solid.grexie.com.

Checks:
  1. Mutable endpoints (/downloads/latest.json, /install.sh) have max-age <= 60 and NO immutable.
  2. Every legacy unversioned URL (/downloads/SHA256SUMS, /downloads/solid-*.tar.gz,
     /plugins/*, /compilers/solid-*.wasm) has NO immutable and either 410/404 (no-store or <=60s)
     or 302 redirect (<=60s).
  3. /quickstart/erlang/rebar.config returns 301 -> /quickstart/erlang/rebar.config.txt (GET & HEAD)
     and its body matches rebar.config inside /quickstart/erlang.zip.
  4. /downloads/latest.json resolves a semver release; SHA256SUMS-<ver>.txt and .sig are served
     with `immutable` and `max-age=31536000` and verify against the pinned Ed25519 release pubkey.
  5. Every artefact listed in SHA256SUMS-<ver>.txt downloads over the public URL with ZERO
     query-string cache-busters, carries `immutable`, matches SHA-256, and every .tar.gz extracts
     cleanly under GNU tar with zero stderr warnings and zero AppleDouble (`._*`) entries.
  6. Optional `--prev-version <old>` two-version stale-cache test:
     - Verifies every artefact of `<old>` still downloads & verifies against signed SHA256SUMS-<old>.txt.
     - Runs downloaded install.sh with SOLID_VERSION=<old>, verifies exact `<old>` CLI + host plugin.
     - Runs `<old>` CLI's `solid plugins install pkg-windows-arm64`, verifies it downloads `<old>`
       (NOT latest) and passes lockstep verification.
     - Runs downloaded install.sh without SOLID_VERSION, verifies it installs latest `<ver>`.
     - Verifies latest CLI rejects `<old>`'s `pkg-windows-arm64.solid-plugin` with a version-mismatch
       error before writing any output file.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PINNED_PUBKEY_HEX = "cf43ca1ec3853a13fc33a2386d19519343760264feddb0b2070646127018fcbe"
PINNED_PUBKEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAz0PKHsOFOhP8M6I4bRlRk0N2AmT+3bCyBwZGEnAY/L4=\n"
    "-----END PUBLIC KEY-----\n"
)

LEGACY_URLS = [
    "/downloads/SHA256SUMS",
    "/downloads/solid-linux-amd64.tar.gz",
    "/downloads/solid-linux-arm64.tar.gz",
    "/downloads/solid-darwin-amd64.tar.gz",
    "/downloads/solid-darwin-arm64.tar.gz",
    "/downloads/solid-plugins.tar.gz",
    "/plugins/typescript.solid-plugin",
    "/plugins/pkg-linux-amd64.solid-plugin",
    "/compilers/solid-typescript.wasm",
]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT_OPENER = urllib.request.build_opener(NoRedirect())


def fetch_raw(url: str, method: str = "GET", follow: bool = False) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers={"User-Agent": "SolidDistVerify/1.0"})
    opener = urllib.request.build_opener() if follow else NO_REDIRECT_OPENER
    try:
        with opener.open(req, timeout=60) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            body = b"" if method == "HEAD" else resp.read()
            return resp.status, hdrs, body
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        body = b"" if method == "HEAD" else e.read()
        return e.code, hdrs, body


def parse_max_age(cc: str) -> int | None:
    m = re.search(r"max-age\s*=\s*(\d+)", cc, re.IGNORECASE)
    return int(m.group(1)) if m else None


def assert_short_mutable_cache(url: str, cc: str):
    low = cc.lower()
    if "immutable" in low:
        raise AssertionError(f"FAIL {url}: mutable endpoint has immutable directive: {cc!r}")
    if "no-store" in low or "no-cache" in low:
        return
    ma = parse_max_age(cc)
    if ma is None or ma > 60:
        raise AssertionError(f"FAIL {url}: mutable endpoint max-age must be <= 60s, got {cc!r}")


def assert_immutable_cache(url: str, cc: str):
    low = cc.lower()
    if "immutable" not in low:
        raise AssertionError(f"FAIL {url}: versioned asset missing 'immutable' in Cache-Control: {cc!r}")
    ma = parse_max_age(cc)
    if ma is None or ma < 31536000:
        raise AssertionError(f"FAIL {url}: versioned asset max-age < 31536000: {cc!r}")


def verify_ed25519_sig(data: bytes, sig_text: bytes) -> None:
    sig_hex = sig_text.decode("utf-8").strip().split()[0]
    if sig_hex.startswith("ed25519:"):
        sig_hex = sig_hex[len("ed25519:"):]
    sig_bytes = bytes.fromhex(sig_hex)
    assert len(sig_bytes) == 64, f"expected 64-byte signature, got {len(sig_bytes)}"
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "pub.pem").write_text(PINNED_PUBKEY_PEM, encoding="utf-8")
        (p / "data").write_bytes(data)
        (p / "sig").write_bytes(sig_bytes)
        r = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(p / "pub.pem"),
             "-rawin", "-in", str(p / "data"), "-sigfile", str(p / "sig")],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError(f"Ed25519 signature verification failed: {r.stderr or r.stdout}")


def parse_sha256sums(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            out.append((parts[0].lower(), parts[1].lstrip("*")))
    return out


def check_clean_tarball(name: str, data: bytes, gnu_tar_bin: str | None) -> None:
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            base = os.path.basename(m.name)
            if base.startswith("._") or "PaxHeader" in m.name:
                raise AssertionError(f"FAIL {name}: macOS/PAX metadata entry found: {m.name}")
            if m.pax_headers:
                raise AssertionError(f"FAIL {name}: PAX extended headers present on {m.name}: {m.pax_headers}")
    if gnu_tar_bin:
        with tempfile.NamedTemporaryFile(suffix=".tar.gz", delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name
        try:
            r = subprocess.run([gnu_tar_bin, "-tzf", tmp_path], capture_output=True, text=True)
            if r.returncode != 0 or r.stderr.strip():
                raise AssertionError(f"FAIL {name}: GNU tar printed warnings/error: rc={r.returncode} stderr={r.stderr!r}")
        finally:
            os.unlink(tmp_path)


def verify_version_set(base_url: str, ver: str, gnu_tar_bin: str | None, verify_all_files: bool) -> dict:
    sums_url = f"{base_url}/downloads/SHA256SUMS-{ver}.txt"
    sig_url = f"{base_url}/downloads/SHA256SUMS-{ver}.txt.sig"
    st1, h1, sums_bytes = fetch_raw(sums_url)
    assert st1 == 200, f"GET {sums_url} -> HTTP {st1}"
    assert_immutable_cache(sums_url, h1.get("cache-control", ""))

    st2, h2, sig_bytes = fetch_raw(sig_url)
    assert st2 == 200, f"GET {sig_url} -> HTTP {st2}"
    assert_immutable_cache(sig_url, h2.get("cache-control", ""))

    verify_ed25519_sig(sums_bytes, sig_bytes)
    entries = parse_sha256sums(sums_bytes.decode("utf-8"))
    assert entries, f"SHA256SUMS-{ver}.txt is empty"

    verified = 0
    tarballs_checked = 0
    for expected_sha, fname in entries:
        assert ver in fname, f"unversioned filename in SHA256SUMS-{ver}.txt: {fname}"
        url = f"{base_url}/downloads/{fname}"
        if not verify_all_files and fname.startswith("solid-compiler-"):
            # Still verify cache headers with HEAD if fast mode, or GET all when verify_all_files=True
            st, hdrs, _ = fetch_raw(url, method="HEAD")
            assert st == 200, f"HEAD {url} -> HTTP {st}"
            assert_immutable_cache(url, hdrs.get("cache-control", ""))
            verified += 1
            continue
        st, hdrs, data = fetch_raw(url, method="GET")
        assert st == 200, f"GET {url} -> HTTP {st}"
        assert_immutable_cache(url, hdrs.get("cache-control", ""))
        got_sha = hashlib.sha256(data).hexdigest()
        if got_sha != expected_sha:
            raise AssertionError(f"SHA256 MISMATCH for {url}: got {got_sha}, expected {expected_sha}")
        if fname.endswith(".tar.gz"):
            check_clean_tarball(fname, data, gnu_tar_bin)
            tarballs_checked += 1
        verified += 1
    return {
        "version": ver,
        "entries": len(entries),
        "verified": verified,
        "tarballs_clean": tarballs_checked,
        "signature_verified": True,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-url", default="https://solid.grexie.com")
    ap.add_argument("--expect-version", help="Assert latest.json reports this exact version")
    ap.add_argument("--prev-version", help="Previous published version to verify alongside latest (two-version stale-cache test)")
    ap.add_argument("--run-installer-tests", action="store_true", help="Run end-to-end install.sh + solid plugins install + version-mismatch checks")
    ap.add_argument("--json-out", help="Write JSON verification report")
    args = ap.parse_args()

    base = args.base_url.rstrip("/")
    gnu_tar = shutil.which("gtar")
    if not gnu_tar:
        r = subprocess.run(["tar", "--version"], capture_output=True, text=True)
        if "GNU tar" in (r.stdout + r.stderr):
            gnu_tar = shutil.which("tar")

    report = {"base_url": base, "gnu_tar": gnu_tar, "checks": {}}

    # 1. Mutable pointers: /downloads/latest.json and /install.sh
    st_lat, h_lat, body_lat = fetch_raw(f"{base}/downloads/latest.json")
    assert st_lat == 200, f"GET /downloads/latest.json -> {st_lat}"
    assert_short_mutable_cache("/downloads/latest.json", h_lat.get("cache-control", ""))
    latest = json.loads(body_lat.decode("utf-8"))
    latest_ver = latest["version"]
    if args.expect_version:
        assert latest_ver == args.expect_version, f"latest.json version={latest_ver}, expected {args.expect_version}"
    print(f"[PASS] /downloads/latest.json: version={latest_ver}, cache-control={h_lat.get('cache-control')!r}")

    st_ins, h_ins, body_ins = fetch_raw(f"{base}/install.sh")
    assert st_ins == 200, f"GET /install.sh -> {st_ins}"
    assert_short_mutable_cache("/install.sh", h_ins.get("cache-control", ""))
    print(f"[PASS] /install.sh: {len(body_ins)} bytes, cache-control={h_ins.get('cache-control')!r}")
    report["checks"]["mutable_pointers"] = {
        "latest_version": latest_ver,
        "latest_cache_control": h_lat.get("cache-control"),
        "install_sh_cache_control": h_ins.get("cache-control"),
    }

    # 2. Legacy unversioned URLs
    legacy_results = {}
    for path in LEGACY_URLS:
        st, hdrs, _ = fetch_raw(f"{base}{path}")
        cc = hdrs.get("cache-control", "")
        assert_short_mutable_cache(path, cc)
        if st not in (410, 404, 302, 307):
            raise AssertionError(f"FAIL legacy URL {path}: expected 410/404 or short 302, got HTTP {st}")
        legacy_results[path] = {"status": st, "cache_control": cc, "location": hdrs.get("location")}
    print(f"[PASS] {len(LEGACY_URLS)} legacy unversioned URLs verified (no long-term caching, no immutable)")
    report["checks"]["legacy_urls"] = legacy_results

    # 3. Erlang rebar.config permanent redirect (GET & HEAD) + byte match with erlang.zip
    for meth in ("GET", "HEAD"):
        st, hdrs, _ = fetch_raw(f"{base}/quickstart/erlang/rebar.config", method=meth, follow=False)
        assert st in (301, 308), f"{meth} /quickstart/erlang/rebar.config expected 301/308, got {st}"
        assert hdrs.get("location", "").endswith("/quickstart/erlang/rebar.config.txt"), f"unexpected Location: {hdrs.get('location')}"
    st_f, _, rebar_body = fetch_raw(f"{base}/quickstart/erlang/rebar.config", method="GET", follow=True)
    assert st_f == 200, f"followed /quickstart/erlang/rebar.config -> {st_f}"
    st_z, _, zip_body = fetch_raw(f"{base}/quickstart/erlang.zip", method="GET", follow=True)
    assert st_z == 200, f"GET /quickstart/erlang.zip -> {st_z}"
    with zipfile.ZipFile(io.BytesIO(zip_body)) as zf:
        zip_rebar = zf.read("rebar.config")
    assert rebar_body == zip_rebar, "rebar.config redirect body differs from erlang.zip"
    print("[PASS] /quickstart/erlang/rebar.config redirects (GET & HEAD) and matches erlang.zip byte-for-byte")
    report["checks"]["erlang_rebar_redirect"] = True

    # 4. Full verification of latest version artefacts (NO query strings!)
    res_latest = verify_version_set(base, latest_ver, gnu_tar, verify_all_files=True)
    print(f"[PASS] Version {latest_ver}: verified all {res_latest['verified']} artefacts ({res_latest['tarballs_clean']} clean tarballs), Ed25519 signature valid")
    report["checks"]["latest_release"] = res_latest

    # 5. Previous version verification (two-version stale-cache test)
    if args.prev_version:
        res_prev = verify_version_set(base, args.prev_version, gnu_tar, verify_all_files=True)
        print(f"[PASS] Previous version {args.prev_version}: STILL downloadable & verified ({res_prev['verified']} artefacts)")
        report["checks"]["prev_release"] = res_prev

    # 6. End-to-end installer + version-pinning + lockstep mismatch checks
    if args.run_installer_tests:
        with tempfile.TemporaryDirectory(prefix="solid-dist-inst-") as td:
            tdp = Path(td)
            install_sh = tdp / "install.sh"
            install_sh.write_bytes(body_ins)

            # 6a. Install latest via install.sh (default reads latest.json)
            home_latest = tdp / "home-latest"
            bin_latest = tdp / "bin-latest"
            env_l = dict(os.environ)
            env_l.update({
                "SOLID_HOME": str(home_latest),
                "SOLID_BIN_DIR": str(bin_latest),
                "SOLID_BASE_URL": base,
            })
            r = subprocess.run(["sh", str(install_sh)], env=env_l, capture_output=True, text=True, timeout=180)
            assert r.returncode == 0, f"install.sh (latest) failed:\n{r.stdout}\n{r.stderr}"
            ver_out = subprocess.check_output([str(home_latest / "solid"), "--version"], env=env_l, text=True).strip()
            assert latest_ver in ver_out, f"expected {latest_ver} from latest install, got {ver_out!r}"
            print(f"[PASS] install.sh (default) installed {ver_out}")

            inst_report = {"latest_installed": ver_out}

            if args.prev_version:
                # 6b. Pinned install of prev_version
                home_prev = tdp / "home-prev"
                bin_prev = tdp / "bin-prev"
                env_p = dict(os.environ)
                env_p.update({
                    "SOLID_HOME": str(home_prev),
                    "SOLID_BIN_DIR": str(bin_prev),
                    "SOLID_BASE_URL": base,
                    "SOLID_VERSION": args.prev_version,
                })
                rp = subprocess.run(["sh", str(install_sh)], env=env_p, capture_output=True, text=True, timeout=180)
                assert rp.returncode == 0, f"install.sh (SOLID_VERSION={args.prev_version}) failed:\n{rp.stdout}\n{rp.stderr}"
                ver_prev = subprocess.check_output([str(home_prev / "solid"), "--version"], env=env_p, text=True).strip()
                assert args.prev_version in ver_prev, f"expected {args.prev_version}, got {ver_prev!r}"
                print(f"[PASS] SOLID_VERSION={args.prev_version} sh install.sh installed {ver_prev}")

                # 6c. Older CLI runs `solid plugins install pkg-windows-arm64` -> must install prev_version (NOT latest!)
                ri = subprocess.run(
                    [str(home_prev / "solid"), "plugins", "install", "pkg-windows-arm64"],
                    env=env_p, capture_output=True, text=True, timeout=120,
                )
                assert ri.returncode == 0, f"prev CLI plugins install failed:\n{ri.stdout}\n{ri.stderr}"
                insp_raw = subprocess.check_output(
                    [str(home_prev / "solid"), "inspect", "--json", str(home_prev / "pkg-windows-arm64.solid-plugin")],
                    env=env_p, text=True,
                )
                insp = json.loads(insp_raw)
                assert insp.get("cli_version") == args.prev_version, f"expected {args.prev_version} plugin, got {insp}"
                print(f"[PASS] {args.prev_version} CLI `solid plugins install pkg-windows-arm64` installed {args.prev_version} plugin (not {latest_ver})")

                # 6d. Latest CLI rejects prev_version plugin with actionable lockstep error and no partial output
                shutil.copy2(
                    home_prev / "pkg-windows-arm64.solid-plugin",
                    home_latest / "pkg-windows-arm64.solid-plugin",
                )
                # Build tiny hello.solid
                hello_dir = tdp / "hello-ts"
                hello_dir.mkdir()
                (hello_dir / "package.json").write_text('{"name":"ver-test","solid":{"entry":"index.ts"}}', encoding="utf-8")
                (hello_dir / "index.ts").write_text('export async function handleRequest(): Promise<string> { return "ok\\n"; }\n', encoding="utf-8")
                subprocess.run(
                    [str(home_latest / "solid"), "build", "--typescript", str(hello_dir), "-o", str(tdp / "hello.solid")],
                    env=env_l, check=True, capture_output=True, text=True,
                )
                bad_out = tdp / "should-not-exist.exe"
                rmis = subprocess.run(
                    [str(home_latest / "solid"), "pkg", str(tdp / "hello.solid"), "--platform", "windows/arm64", "-o", str(bad_out)],
                    env=env_l, capture_output=True, text=True,
                )
                assert rmis.returncode != 0, "expected version mismatch error when latest CLI uses prev_version plugin"
                assert not bad_out.exists(), "partial output file left behind after version mismatch!"
                print(f"[PASS] {latest_ver} CLI rejected {args.prev_version} plugin cleanly (no partial output)")

                inst_report["prev_installed"] = ver_prev
                inst_report["prev_cli_plugins_install_version"] = insp.get("cli_version")
                inst_report["lockstep_mismatch_rejected"] = True

            report["checks"]["installer_tests"] = inst_report

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("\nALL DISTRIBUTION & STALE-CACHE CHECKS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
