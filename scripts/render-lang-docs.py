#!/usr/bin/env python3
"""
Compile Solid Language Compiler Markdown specs (`examples/website/public/langs/*.md`)
into Fortitude FRC/FIP-styled editorial HTML subpages with interactive runnable snippets.
"""
from __future__ import annotations

import html
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LANGS_DIR = ROOT / "examples" / "website" / "public" / "langs"

LANG_CATALOG = [
    ("typescript", "SOL-TS", "TypeScript", "--typescript", "npm package.json + tsconfig.json",
     "Strict zero-any TypeScript compiler with number -> f64, deep type traversal, and package.json solid manifests."),
    ("rust", "SOL-RS", "Rust", "--rust", "Cargo.toml + [package.metadata.solid]",
     "Solid-focused Rust syntax lowering directly to canonical Solid IR with zero LLVM dependency."),
    ("go", "SOL-GO", "Go", "--go", "go.mod + multi-file packages",
     "Go module packages, structs, methods, slices, and defer compiled directly into compact WASI P2 components."),
    ("c", "SOL-C", "C", "--c", "CMakeLists.txt / meson.build / Makefile",
     "Deterministic C11-style procedural code with structs, arrays, and printf without libc bloat or LLVM."),
    ("cpp", "SOL-CPP", "C++", "--cpp", "CMakeLists.txt / vcpkg.json / meson.build",
     "Modern C++ classes, namespaces, auto, std::cout, and std::vector compiled to compact Solid IR."),
    ("swift", "SOL-SW", "Swift", "--swift", "SwiftPM Package.swift",
     "Expressive Swift functions, structs, classes, optionals, and string interpolation targeting WASI Preview 2."),
    ("java", "SOL-JV", "Java", "--java", "Gradle build.gradle.kts / pom.xml",
     "Modern Gradle multi-project Java classes, methods, records, and collections with zero JVM startup overhead."),
    ("python", "SOL-PY", "Python", "--python", "PEP 621 pyproject.toml + [tool.solid]",
     "Typed Python with strict zero-Any enforcement, f-strings, dataclasses, and list comprehensions."),
    ("cs", "SOL-CS", "C#", "--cs", "SDK-style *.csproj + ProjectReference",
     "Modern C# classes, records, properties, string interpolation, and Console.WriteLine without a CLR runtime."),
    ("vb", "SOL-VB", "Visual Basic", "--vb", "SDK-style *.vbproj + ProjectReference",
     "Visual Basic Module/Sub/Function/Class programs compiled straight into deterministic WASI P2 modules."),
    ("ruby", "SOL-RB", "Ruby", "--ruby", "Bundler Gemfile + *.gemspec",
     "Idiomatic Ruby classes, def/end methods, string interpolation, and arrays compiled to compact Wasm."),
    ("pages", "SOL-PG", "Grexie Pages", "--pages", "GitHub Markdown + Cascading CSS (pages.grexie.com)",
     "Compile a directory of GitHub Markdown, header/sidebar/footer layouts, cascading CSS, social embeds, and [login] into a portable .solid site."),
]

PAGE_META = {
    "index": ("SOLID-COMP", "Architecture", "Unified Multi-Language Compiler Infrastructure & Bindings"),
    "typescript": ("SOL-TS", "npm · package.json", "TypeScript Compiler & Bindings"),
    "rust": ("SOL-RS", "Cargo · Cargo.toml", "Rust Compiler & Bindings"),
    "go": ("SOL-GO", "Go Modules · go.mod", "Go Compiler & Bindings"),
    "c": ("SOL-C", "CMake / Meson / Make", "C Compiler & Bindings"),
    "cpp": ("SOL-CPP", "CMake / vcpkg / Meson", "C++ Compiler & Bindings"),
    "swift": ("SOL-SW", "SwiftPM · Package.swift", "Swift Compiler & Bindings"),
    "java": ("SOL-JV", "Gradle · build.gradle.kts", "Java Compiler & Bindings"),
    "python": ("SOL-PY", "PEP 621 · pyproject.toml", "Python Compiler & Bindings"),
    "cs": ("SOL-CS", ".NET SDK · *.csproj", "C# Compiler & Bindings"),
    "vb": ("SOL-VB", ".NET SDK · *.vbproj", "Visual Basic Compiler & Bindings"),
    "ruby": ("SOL-RB", "Bundler · Gemfile", "Ruby Compiler & Bindings"),
    "pages": ("SOL-PG", "Grexie Pages · pages.grexie.com", "Grexie Pages Compiler & Runtime"),
}


def slugify(text: str) -> str:
    s = re.sub(r"`([^`]+)`", r"\1", text).lower()
    parts = [p for p in re.split(r"[^a-z0-9]+", s) if p]
    return "-".join(parts) or "section"


def inline_md(text: str) -> str:
    # Protect inline code spans first
    codes: list[str] = []

    def repl_code(m: re.Match[str]) -> str:
        idx = len(codes)
        codes.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{idx}\x00"

    text = re.sub(r"`([^`]+)`", repl_code, text)
    text = html.escape(text)
    # Links [label](url)
    text = re.sub(
        r"\[([^\]]+)\]\(([^)]+)\)",
        lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>',
        text,
    )
    # Bold **text**
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    # Italic *text*
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    for idx, code_html in enumerate(codes):
        text = text.replace(f"\x00CODE{idx}\x00", code_html)
    return text


def render_catalog_grid() -> str:
    cards = []
    for slug, code, name, flag, pkg, desc in LANG_CATALOG:
        cards.append(
            f'<a class="lang-card" href="/langs/{slug}">'
            f'<div class="lang-card-top"><span class="lang-code">{html.escape(code)}</span>'
            f'<span class="lang-flag">solid build {html.escape(flag)}</span></div>'
            f'<h3>{html.escape(name)}</h3>'
            f'<p>{html.escape(desc)}</p>'
            f'<div class="lang-pkg">{html.escape(pkg)}</div>'
            f'</a>'
        )
    return '<div class="lang-grid">\n' + "\n".join(cards) + "\n</div>"


def render_markdown(md: str) -> tuple[str, list[tuple[str, str]], str, list[tuple[str, str]]]:
    lines = md.splitlines()
    title = ""
    i = 0
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i < len(lines) and lines[i].startswith("# "):
        title = lines[i][2:].strip()
        i += 1

    # Extract leading metadata list (`- **Key:** Value`)
    metadata: list[tuple[str, str]] = []
    while i < len(lines) and not lines[i].strip():
        i += 1
    while i < len(lines):
        m = re.match(r"^- \*\*([^:]+):\*\*\s*(.+)$", lines[i].strip())
        if m:
            metadata.append((m.group(1).strip(), m.group(2).strip()))
            i += 1
        else:
            break

    body_lines = lines[i:]
    toc: list[tuple[str, str]] = []
    used_ids: set[str] = set()
    out: list[str] = []

    def unique_id(label: str) -> str:
        base = slugify(label)
        cand = base
        n = 2
        while cand in used_ids:
            cand = f"{base}-{n}"
            n += 1
        used_ids.add(cand)
        return cand

    idx = 0
    n = len(body_lines)
    while idx < n:
        line = body_lines[idx]
        stripped = line.strip()

        if not stripped:
            idx += 1
            continue

        if stripped == "{{LANG_GRID}}":
            out.append(render_catalog_grid())
            idx += 1
            continue

        if stripped == "---":
            out.append("<hr>")
            idx += 1
            continue

        # Fenced code blocks (including interactive `run-<lang>` blocks!)
        if stripped.startswith("```"):
            info = stripped[3:].strip()
            idx += 1
            code_lines: list[str] = []
            while idx < n and not body_lines[idx].strip().startswith("```"):
                code_lines.append(body_lines[idx])
                idx += 1
            if idx < n:
                idx += 1  # consume closing ```
            code_text = "\n".join(code_lines)

            m_run = re.match(r"^run-([a-z0-9]+)(?:\s+title=\"([^\"]+)\")?", info)
            if m_run:
                run_lang = m_run.group(1)
                run_title = m_run.group(2) or f"snippet.{run_lang}"
                out.append(
                    f'<div class="runnable-card" data-lang="{html.escape(run_lang)}">'
                    f'<div class="tools">'
                    f'<span>{html.escape(run_title)} · <strong>{html.escape(run_lang)}</strong></span>'
                    f'<div class="tools-actions">'
                    f'<button type="button" class="btn-run-wasm">Run in Browser (Wasm)</button>'
                    f'<button type="button" class="btn-run-sandbox">Run in Metered Sandbox</button>'
                    f'<button type="button" class="btn-reset">Reset</button>'
                    f'<button type="button" class="btn-copy">Copy</button>'
                    f'</div></div>'
                    f'<textarea class="runnable-editor" spellcheck="false" aria-label="Editable {html.escape(run_lang)} example">{html.escape(code_text)}</textarea>'
                    f'<div class="runnable-output" hidden>'
                    f'<div class="runnable-meta"></div>'
                    f'<pre class="runnable-console"></pre>'
                    f'</div></div>'
                )
            else:
                label = info or "code"
                out.append(
                    f'<div class="listing">'
                    f'<div class="tools"><span>{html.escape(label)}</span>'
                    f'<button type="button" class="btn-copy-static">Copy</button></div>'
                    f'<pre><code>{html.escape(code_text)}</code></pre>'
                    f'</div>'
                )
            continue

        # Headings
        hm = re.match(r"^(#{2,4})\s+(.+)$", stripped)
        if hm:
            level = len(hm.group(1))
            heading_raw = hm.group(2).strip()
            hid = unique_id(heading_raw)
            if level == 2:
                toc.append((hid, re.sub(r"`([^`]+)`", r"\1", heading_raw)))
            out.append(
                f'<h{level} id="{hid}">{inline_md(heading_raw)}'
                f'<a class="anchor" href="#{hid}" aria-label="Link to {html.escape(heading_raw)}">#</a>'
                f'</h{level}>'
            )
            idx += 1
            continue

        # Blockquote
        if stripped.startswith(">"):
            bq: list[str] = []
            while idx < n and body_lines[idx].strip().startswith(">"):
                bq.append(body_lines[idx].strip().lstrip(">").strip())
                idx += 1
            out.append(f"<blockquote><p>{inline_md(' '.join(bq))}</p></blockquote>")
            continue

        # Markdown Table
        if "|" in stripped and idx + 1 < n and re.match(r"^\|?[\s:-]+\|[\s|:-]+$", body_lines[idx + 1].strip()):
            def split_row(r: str) -> list[str]:
                r = r.strip().strip("|")
                return [c.strip() for c in r.split("|")]

            headers = split_row(body_lines[idx])
            idx += 2  # skip header + separator
            rows: list[list[str]] = []
            while idx < n and "|" in body_lines[idx] and body_lines[idx].strip():
                rows.append(split_row(body_lines[idx]))
                idx += 1
            thead = "".join(f"<th>{inline_md(h)}</th>" for h in headers)
            tbody = "".join(
                "<tr>" + "".join(f"<td>{inline_md(c)}</td>" for c in r) + "</tr>"
                for r in rows
            )
            out.append(
                f'<div class="table-scroll" role="region" tabindex="0">'
                f"<table><thead><tr>{thead}</tr></thead><tbody>{tbody}</tbody></table>"
                f"</div>"
            )
            continue

        # Unordered list
        if re.match(r"^[-*]\s+", stripped):
            items: list[str] = []
            while idx < n and re.match(r"^[-*]\s+", body_lines[idx].strip()):
                items.append(re.sub(r"^[-*]\s+", "", body_lines[idx].strip()))
                idx += 1
            out.append("<ul>" + "".join(f"<li>{inline_md(it)}</li>" for it in items) + "</ul>")
            continue

        # Ordered list
        if re.match(r"^\d+\.\s+", stripped):
            items = []
            while idx < n and re.match(r"^\d+\.\s+", body_lines[idx].strip()):
                items.append(re.sub(r"^\d+\.\s+", "", body_lines[idx].strip()))
                idx += 1
            out.append("<ol>" + "".join(f"<li>{inline_md(it)}</li>" for it in items) + "</ol>")
            continue

        # Paragraph
        para: list[str] = []
        while idx < n:
            cur = body_lines[idx].strip()
            if (
                not cur
                or cur.startswith("#")
                or cur.startswith("```")
                or cur.startswith(">")
                or cur == "---"
                or cur == "{{LANG_GRID}}"
                or re.match(r"^[-*]\s+", cur)
                or re.match(r"^\d+\.\s+", cur)
            ):
                break
            para.append(cur)
            idx += 1
        out.append(f"<p>{inline_md(' '.join(para))}</p>")

    return title, metadata, "\n".join(out), toc


def render_page(slug: str, md_path: Path) -> str:
    raw = md_path.read_text(encoding="utf-8")
    title, metadata, article_html, toc = render_markdown(raw)
    code_label, category, fallback_title = PAGE_META.get(
        slug, (f"SOL-{slug.upper()}", "Language Compiler", title or slug)
    )
    page_title = title or fallback_title
    raw_href = f"/langs/{slug}.md?raw=1"

    meta_html = ""
    if metadata:
        pairs = "".join(
            f"<dt>{html.escape(k)}</dt><dd>{inline_md(v)}</dd>" for k, v in metadata
        )
        meta_html = f'<dl class="metadata">{pairs}</dl>\n'

    toc_links = "".join(
        f'<a href="#{hid}">{html.escape(label)}</a>' for hid, label in toc
    )
    contents_html = (
        f'<details open><summary>On this page</summary><nav aria-label="Contents">{toc_links}</nav></details>'
        if toc
        else ""
    )

    aside_back = (
        '<a class="back" href="/">← Solid Runtime Home</a>'
        if slug == "index"
        else '<a class="back" href="/langs/">← All 11 Languages</a><a class="back" href="/">← Solid Runtime Home</a>'
    )

    return f"""<!doctype html>
<html lang="en" id="top">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(page_title)} · Solid</title>
  <link rel="alternate" type="text/markdown" href="{raw_href}">
  <link rel="stylesheet" href="/styles.css">
  <link rel="stylesheet" href="/reader.css">
  <script defer src="/lang-runner.js"></script>
</head>
<body class="reader">
  <a class="skip" href="#article">Skip to content</a>
  <header class="nav">
    <div class="nav-inner">
      <a class="brand" href="/">
        <span class="brand-mark">S</span>
        <span>Solid</span>
      </a>
      <a class="catalog" href="/langs/">Language Compilers</a>
      <a class="raw" href="{raw_href}" type="text/markdown">
        <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true"><path d="m7 7-5 5 5 5m10-10 5 5-5 5m-4-13-3 16"/></svg>
        <span>View </span>Markdown
      </a>
    </div>
    <div class="progress" aria-hidden="true"></div>
  </header>
  <main>
    <div class="mast">
      <div class="measure">
        <div class="identity">
          <strong>{html.escape(code_label)}</strong>
          <span class="status">Embedded Pure Rust · Zero LLVM</span>
          <span class="category">{html.escape(category)}</span>
        </div>
        <h1>{inline_md(page_title)}</h1>
        <div class="seal" aria-hidden="true">
          <svg viewBox="0 0 260 260" fill="none">
            <circle cx="130" cy="130" r="118" stroke="#2997ff" stroke-opacity=".24" stroke-dasharray="2 7"/>
            <circle cx="130" cy="130" r="92" stroke="#64d2ff" stroke-opacity=".35"/>
            <polygon points="130,38 208,83 208,177 130,222 52,177 52,83" stroke="#2997ff" stroke-width="1.6" stroke-opacity=".65" fill="rgba(0,113,227,0.10)"/>
            <polygon points="130,68 182,98 182,162 130,192 78,162 78,98" stroke="#64d2ff" stroke-width="1.4" stroke-opacity=".8" fill="rgba(41,151,255,0.16)"/>
            <circle cx="130" cy="130" r="14" fill="#64d2ff" fill-opacity=".85"/>
          </svg>
        </div>
      </div>
    </div>
    <div class="measure layout">
      <aside>
        {contents_html}
        <div class="aside-links">{aside_back}</div>
      </aside>
      <article id="article">
        {meta_html}{article_html}
      </article>
    </div>
  </main>
  <footer class="measure">
    <a href="/langs/">Solid Language Compilers (11 Languages)</a>
    <a href="/#playground">Live Metered Sandbox</a>
    <a href="#top">Back to top ↑</a>
  </footer>
</body>
</html>
"""


def main() -> None:
    if not LANGS_DIR.is_dir():
        raise SystemExit(f"Missing directory: {LANGS_DIR}")
    count = 0
    for md_path in sorted(LANGS_DIR.glob("*.md")):
        slug = md_path.stem
        html_out = render_page(slug, md_path)
        out_path = LANGS_DIR / f"{slug}.html"
        out_path.write_text(html_out, encoding="utf-8")
        count += 1
    print(f"Rendered {count} language documentation pages into {LANGS_DIR}")


if __name__ == "__main__":
    main()
