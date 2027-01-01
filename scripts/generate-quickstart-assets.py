#!/usr/bin/env python3
"""
Generates shared Docker / Compose / Caddy configuration files inside each
`examples/quickstart/<slug>/` project and exports deterministic downloadable
files, `<slug>.zip` archives, and `quickstart-data.json` from the single
canonical registry (`registry/languages.json`).

Use `--check` in CI to fail if any generated file or published quickstart
download drifts from the repository source files.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import shutil
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY_PATH = ROOT / "registry" / "languages.json"
EXAMPLES_DIR = ROOT / "examples" / "quickstart"

DOCKERIGNORE_CONTENT = """.git
.env
.solid-signing.key
*.key
*.solid
solid-app
dist/
target/
node_modules/
__pycache__/
"""

GITIGNORE_CONTENT = """.env
.solid-signing.key
*.key
*.solid
solid-app
dist/
target/
node_modules/
__pycache__/
"""

CADDYFILE_CONTENT = """{$SITE_DOMAIN:localhost} {
    reverse_proxy app:8080
}
"""

ENV_EXAMPLE_CONTENT = """# Optional configuration read by the quickstart app (copy to .env to override).
# Never commit real secrets to Git — pass secrets via Docker Compose secrets instead.
GREETING=Hello from Solid!
PORT=8080

# Solid runtime metering limits enforced per request inside the packaged binary
SOLID_FUEL_DEFAULT=10000000
SOLID_TIMEOUT_MS=2000
SOLID_MAX_MEMORY_BYTES=33554432

# Optional domain for `docker compose --profile https up -d` (defaults to localhost)
SITE_DOMAIN=localhost
"""


def render_dockerfile(entry: dict, images: dict) -> str:
    builder = images["builder"]
    runtime = images["runtime"]
    precompile_cmd = entry["precompile_cmd"]
    return f"""# syntax=docker/dockerfile:1.7
FROM {builder} AS builder
WORKDIR /app
COPY . .

# Compile ahead of time (.cwasm embedded) and package a signed self-booting executable.
# Signing key is passed via a BuildKit secret mount so private keys never enter image layers.
RUN --mount=type=secret,id=solid_signing_key,required=false \\
    mkdir -p /out && \\
    {precompile_cmd} && \\
    if [ -s /run/secrets/solid_signing_key ]; then \\
      solid pkg app.solid -o /out/solid-app --sign-key "$(tr -d '\\r\\n' < /run/secrets/solid_signing_key)"; \\
    else \\
      solid pkg app.solid -o /out/solid-app; \\
    fi

FROM {runtime}
COPY --from=builder --chown=65532:65532 /out/solid-app /app/solid-app
EXPOSE 8080
ENTRYPOINT ["/app/solid-app"]
"""


def render_compose(entry: dict) -> str:
    mount_spec = "/data:/content" if entry["slug"] == "pages" else "/data:/data"
    return f"""services:
  app:
    # Runs the signed image built in step 7 (`docker build --secret id=solid_signing_key,src=.solid-signing.key -t solid-quickstart-{entry['slug']}:local .`).
    # Start with `docker compose up -d` (omit `--build` so Compose uses your signed image rather than rebuilding unsigned).
    image: solid-quickstart-{entry['slug']}:local
    build:
      context: .
      dockerfile: Dockerfile
    ports:
      - "127.0.0.1:8080:8080"
    env_file:
      - path: .env
        required: false
    environment:
      PORT: "8080"
      GREETING: "${{GREETING:-Hello from Solid!}}"
      SOLID_MOUNT: "{mount_spec}"
      SOLID_FUEL_DEFAULT: "${{SOLID_FUEL_DEFAULT:-10000000}}"
      SOLID_TIMEOUT_MS: "${{SOLID_TIMEOUT_MS:-2000}}"
      SOLID_MAX_MEMORY_BYTES: "${{SOLID_MAX_MEMORY_BYTES:-33554432}}"
      # Optional: enforce Ed25519 startup signature verification (from `solid keygen`):
      # SOLID_TRUSTED_KEY: "${{SOLID_TRUSTED_KEY:-}}"
    # Optional Docker Compose secrets (never commit secret files to Git):
    # secrets:
    #   - app_secret
    volumes:
      - app_data:/data
    read_only: true
    tmpfs:
      - /tmp
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 128m
    cpus: 0.5
    restart: unless-stopped

  # Optional HTTPS reverse proxy with automatic TLS (local CA for localhost, Let's Encrypt for a domain).
  # Start with: docker compose --profile https up -d
  caddy:
    image: caddy:2-alpine
    profiles: ["https"]
    ports:
      - "80:80"
      - "443:443"
    environment:
      SITE_DOMAIN: "${{SITE_DOMAIN:-localhost}}"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
    depends_on:
      - app
    restart: unless-stopped

volumes:
  app_data:
  caddy_data:
  caddy_config:

# secrets:
#   app_secret:
#     file: ./secrets/app_secret.txt
"""


def deterministic_zip_bytes(project_dir: Path, slug: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        files = sorted(
            p for p in project_dir.rglob("*")
            if p.is_file() and p.name != ".DS_Store" and not p.name.endswith(".solid")
        )
        for p in files:
            rel = p.relative_to(project_dir).as_posix()
            zi = zipfile.ZipInfo(rel, date_time=(2027, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zf.writestr(zi, p.read_bytes())
    return buf.getvalue()


def sync_file(path: Path, content: bytes, check: bool, diffs: list[str]) -> None:
    if check:
        if not path.is_file() or path.read_bytes() != content:
            diffs.append(str(path))
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Verify generated files match without modifying")
    parser.add_argument(
        "--export-dir",
        action="append",
        default=[],
        help="Destination public/quickstart directory to populate (may be given multiple times)",
    )
    args = parser.parse_args()

    reg = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    entries = reg["entries"]
    images = reg["docker_images"]

    # Validate registry counts
    lang_entries = [e for e in entries if e["kind"] == "language"]
    if len(lang_entries) != reg["language_count"]:
        print(f"ERROR: registry language_count={reg['language_count']} != {len(lang_entries)}", file=sys.stderr)
        return 1
    if len(entries) != reg["plugin_count"]:
        print(f"ERROR: registry plugin_count={reg['plugin_count']} != {len(entries)}", file=sys.stderr)
        return 1

    diffs: list[str] = []
    manifest_out = {
        "version": reg["version"],
        "language_count": reg["language_count"],
        "plugin_count": reg["plugin_count"],
        "default_slug": reg["default_slug"],
        "hosted_domain": reg["hosted_domain"],
        "docker_images": images,
        "entries": [],
    }

    for entry in entries:
        slug = entry["slug"]
        proj_dir = EXAMPLES_DIR / slug
        if not proj_dir.is_dir():
            print(f"ERROR: missing quickstart example directory {proj_dir}", file=sys.stderr)
            return 1

        # Shared Docker/Compose/Caddy/Git files
        shared = {
            "Dockerfile": render_dockerfile(entry, images).encode("utf-8"),
            ".dockerignore": DOCKERIGNORE_CONTENT.encode("utf-8"),
            ".gitignore": GITIGNORE_CONTENT.encode("utf-8"),
            "docker-compose.yml": render_compose(entry).encode("utf-8"),
            ".env.example": ENV_EXAMPLE_CONTENT.encode("utf-8"),
            "Caddyfile": CADDYFILE_CONTENT.encode("utf-8"),
        }
        for fname, data in shared.items():
            sync_file(proj_dir / fname, data, args.check, diffs)

        # Collect all project files for quickstart JSON & downloadable mirror
        all_files = sorted(
            p for p in proj_dir.rglob("*")
            if p.is_file() and p.name != ".DS_Store" and not p.name.endswith(".solid")
        )
        source_files = []
        docker_files = []
        for p in all_files:
            rel = p.relative_to(proj_dir).as_posix()
            # Cloudflare Managed WAF blocks direct GET requests to `*.config` paths (e.g. Erlang `rebar.config`).
            # Serve the plain-text mirror at `<rel>.txt` while keeping exact `<rel>` inside `<slug>.zip` and the `download` attribute.
            mirror_rel = f"{rel}.txt" if rel.endswith(".config") else rel
            text = p.read_text(encoding="utf-8")
            rec = {
                "path": rel,
                "url": f"/quickstart/{slug}/{mirror_rel}",
                "content": text,
            }
            if rel in shared:
                docker_files.append(rec)
            else:
                source_files.append(rec)

        zip_bytes = deterministic_zip_bytes(proj_dir, slug)
        for exp in args.export_dir:
            exp_root = Path(exp)
            sync_file(exp_root / f"{slug}.zip", zip_bytes, args.check, diffs)
            for p in all_files:
                rel = p.relative_to(proj_dir).as_posix()
                mirror_rel = f"{rel}.txt" if rel.endswith(".config") else rel
                sync_file(exp_root / slug / mirror_rel, p.read_bytes(), args.check, diffs)

        entry_out = dict(entry)
        entry_out["zip_url"] = f"/quickstart/{slug}.zip"
        entry_out["files"] = source_files
        entry_out["docker_files"] = docker_files
        manifest_out["entries"].append(entry_out)

    json_bytes = (json.dumps(manifest_out, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    for exp in args.export_dir:
        sync_file(Path(exp) / "quickstart-data.json", json_bytes, args.check, diffs)

    if args.check:
        if diffs:
            print("DRIFT DETECTED in quickstart generated files:", file=sys.stderr)
            for d in diffs:
                print(f"  - {d}", file=sys.stderr)
            return 1
        print(f"OK: all {len(entries)} quickstart examples and exports match repository source.")
    else:
        print(f"Generated shared Docker/Compose/Caddy files and exports for {len(entries)} languages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
