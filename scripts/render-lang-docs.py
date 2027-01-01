#!/usr/bin/env python3
"""
Compile Solid Language Compiler Markdown specs (`examples/website/public/langs/*.md`)
into Fortitude FRC/FIP-styled editorial HTML subpages with interactive runnable snippets.
"""
from __future__ import annotations

import html
import json
import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LANGS_DIR = ROOT / "examples" / "website" / "public" / "langs"
REGISTRY_PATH = ROOT / "registry" / "languages.json"

def load_registry_map() -> dict[str, dict]:
    if not REGISTRY_PATH.is_file():
        return {}
    data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    return {e["slug"]: e for e in data.get("entries", [])}

REGISTRY_BY_SLUG = load_registry_map()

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
    ("fortran", "SOL-F90", "Fortran", "--fortran", "fpm.toml + *.f90 / *.f95 / *.f03 / *.f08",
     "Modern Fortran 90+ modules, derived types, arrays, recursion, and math intrinsics compiled to compact WASI P2."),
    ("haskell", "SOL-HS", "Haskell", "--haskell", "Cabal *.cabal + Stack package.yaml",
     "Functional Haskell with pattern matching, guards, data records, and do-blocks compiled ahead of time without GHC."),
    ("apl", "SOL-APL", "APL", "--apl", "*.apl / *.aplf / *.dyalog",
     "Classic APL (A Programming Language) with right-to-left evaluation, Unicode glyphs, iota, reductions, and recursive dfns."),
    ("cobol", "SOL-COB", "COBOL", "--cobol", "*.cob / *.cbl / *.cpy",
     "Classic COBOL DIVISIONS, WORKING-STORAGE PIC variables, PERFORM VARYING loops, COMPUTE, and DISPLAY without GnuCOBOL."),
    ("kotlin", "SOL-KT", "Kotlin", "--kotlin", "Gradle build.gradle.kts + *.kt",
     "Modern Kotlin functions, data classes, when expressions, ranges, and string templates compiled ahead of time without JVM."),
    ("zig", "SOL-ZIG", "Zig", "--zig", "build.zig + *.zig",
     "Solid-focused Zig structs, methods, loops, slices, and std.debug.print compiled cleanly with zero LLVM."),
    ("erlang", "SOL-ERL", "Erlang", "--erlang", "rebar.config + *.erl",
     "Functional Erlang modules with multi-clause pattern matching, when guards, lists, and io:format without BEAM."),
    ("lua", "SOL-LUA", "Lua", "--lua", "*.lua",
     "Idiomatic Lua 5.4 scripts with 1-based tables, numeric/ipairs loops, string concat, and math stdlib."),
    ("pascal", "SOL-PAS", "Pascal", "--pascal", "*.pas / *.pp / *.dpr",
     "Classic ISO/Free Pascal programs, records, functions, procedures, and WriteLn compiled directly to WASI P2."),
    ("ada", "SOL-ADA", "Ada", "--ada", "*.adb / *.ads / *.gpr",
     "Strongly typed Ada procedures, nested functions, records, loops, attributes ('Image/'Length), and Ada.Text_IO without GNAT."),
    ("prolog", "SOL-PL", "Prolog", "--prolog", "*.pl / *.pro / *.prolog",
     "Logic programming in Prolog with facts, unification rules, arithmetic is, recursion, and write/writeln."),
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
    "fortran": ("SOL-F90", "fpm · fpm.toml", "Fortran 90+ Compiler & Bindings"),
    "haskell": ("SOL-HS", "Cabal / Stack · *.cabal", "Haskell Compiler & Bindings"),
    "apl": ("SOL-APL", "APL · *.apl", "APL Compiler & Bindings"),
    "cobol": ("SOL-COB", "COBOL · *.cob", "COBOL Compiler & Bindings"),
    "kotlin": ("SOL-KT", "Gradle · *.kt", "Kotlin Compiler & Bindings"),
    "zig": ("SOL-ZIG", "Zig · build.zig", "Zig Compiler & Bindings"),
    "erlang": ("SOL-ERL", "rebar3 · *.erl", "Erlang Compiler & Bindings"),
    "lua": ("SOL-LUA", "Lua 5.4 · *.lua", "Lua Compiler & Bindings"),
    "pascal": ("SOL-PAS", "Pascal · *.pas", "Pascal Compiler & Bindings"),
    "ada": ("SOL-ADA", "Ada · *.adb", "Ada Compiler & Bindings"),
    "prolog": ("SOL-PL", "Prolog · *.pl", "Prolog Compiler & Bindings"),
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


LANG_ICONS: dict[str, tuple[str, str]] = {
    "typescript": (
        "#3178C6",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#3178C6"/><path d="M12.5 23.2h10.5v2.6h-3.8V36h-2.9V25.8h-3.8v-2.6Zm11.7 9.4c.8.6 2 1 3.3 1 1.3 0 2.1-.5 2.1-1.3 0-.8-.6-1.2-2.2-1.7-2.2-.7-3.5-1.8-3.5-3.6 0-2.1 1.7-3.6 4.5-3.6 1.4 0 2.6.3 3.4.8l-.8 2.4c-.7-.4-1.6-.7-2.6-.7-1.2 0-1.8.5-1.8 1.2 0 .8.7 1.1 2.4 1.7 2.2.8 3.3 1.8 3.3 3.7 0 2.2-1.7 3.8-4.8 3.8-1.6 0-3-.4-3.9-1l.6-2.7Z" fill="#fff"/></svg>',
    ),
    "rust": (
        "rgba(222,165,132,0.22)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><circle cx="16" cy="16" r="10.5" stroke="#1d1d1f" stroke-width="2.4"/><circle cx="16" cy="16" r="13.2" stroke="#1d1d1f" stroke-width="2.2" stroke-dasharray="2.4 2.75"/><path d="M11 21V11h6.2c2.5 0 4 1.2 4 3.2 0 1.6-.9 2.6-2.3 3l2.6 3.8h-3.1l-2.2-3.4h-2.4V21H11Zm2.8-5.6h3c1 0 1.6-.4 1.6-1.2 0-.8-.6-1.2-1.6-1.2h-3v2.4Z" fill="#1d1d1f"/></svg>',
    ),
    "go": (
        "rgba(0,173,216,0.14)",
        '<svg width="32" height="22" viewBox="0 0 40 24" fill="none"><path d="M2 8.5h6.5M1 12.5h5.5M3 16.5h4.5" stroke="#00ADD8" stroke-width="2" stroke-linecap="round"/><path d="M22.2 12.2c0-4.4-3-7.4-7.1-7.4-4.3 0-7.4 3.2-7.4 7.4 0 4.3 3 7.3 7.3 7.3 3.9 0 6.8-2.5 7.1-6.2h-6.6v-2.4h9.7v1.3c0 5.7-4 9.7-10.2 9.7-6 0-10.2-4.2-10.2-9.7 0-5.6 4.3-9.8 10.3-9.8 3.9 0 7 1.7 8.8 4.4l-2.6 1.9c-1.2-1.7-3.4-2.8-6.1-2.8" fill="#00ADD8"/><circle cx="31.5" cy="12.2" r="6.3" stroke="#00ADD8" stroke-width="3.2"/></svg>',
    ),
    "c": (
        "rgba(0,89,156,0.12)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><polygon points="16,2 28,9 28,23 16,30 4,23 4,9" fill="#00599C"/><polygon points="16,2 28,9 28,23 16,16" fill="#004482"/><path d="M16 9.5a6.5 6.5 0 1 0 5.6 9.75l-2.8-1.62A3.25 3.25 0 1 1 18.8 14.37l2.8-1.62A6.5 6.5 0 0 0 16 9.5Z" fill="#fff"/></svg>',
    ),
    "cpp": (
        "rgba(0,89,156,0.12)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><polygon points="16,2 28,9 28,23 16,30 4,23 4,9" fill="#00599C"/><polygon points="16,2 28,9 28,23 16,16" fill="#004482"/><path d="M16 9.5a6.5 6.5 0 1 0 5.6 9.75l-2.8-1.62A3.25 3.25 0 1 1 18.8 14.37l2.8-1.62A6.5 6.5 0 0 0 16 9.5Z" fill="#fff"/><path d="M22.2 15.1h1.1v-1.1h.9v1.1h1.1v.9h-1.1v1.1h-.9V16h-1.1v-.9Zm3.6 0h1.1v-1.1h.9v1.1h1.1v.9h-1.1v1.1h-.9V16h-1.1v-.9Z" fill="#fff"/></svg>',
    ),
    "swift": (
        "#F05138",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#F05138"/><path d="M26.5 11.5c5.8 4.4 7.7 11.7 4.7 17.5 1.8 1.5 2.4 3.4 2.1 4.6-1.4-1.8-4.2-1.8-6.4-.8-5.9 2.6-13.7.4-17.8-6.2 3.8 2.4 8.5 2.5 11.8.3-4.6-2.8-8.1-7.4-9.8-12.1 2.9 2.7 6.3 5 9.8 6.5-2.6-2.9-4.7-6.3-5.9-9.5 3.2 3.2 7.2 6.1 11.2 8 1.4-3.1.9-6.2.3-8.3Z" fill="#fff"/></svg>',
    ),
    "java": (
        "rgba(234,45,46,0.1)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><path d="M15.2 5.2c1.6 1.8-.9 3.4-.9 5.2 0 1.2.9 2.1 1.7 2.8-1.7-1.1-3.1-2.1-3.1-3.8 0-1.9 2-2.7 2.3-4.2Zm4.1 1.6c.9 1.3-.9 2.5-.9 3.8 0 .9.7 1.6 1.2 2.2-1.4-.8-2.4-1.6-2.4-2.9 0-1.4 1.5-2.1 2.1-3.1Z" fill="#EA2D2E"/><path d="M8.5 15.5h12.2v4.6a5.4 5.4 0 0 1-5.4 5.4h-1.4a5.4 5.4 0 0 1-5.4-5.4v-4.6Z" fill="#5382A1"/><path d="M20.7 16.8h2a2.5 2.5 0 0 1 0 5h-2" stroke="#5382A1" stroke-width="2" stroke-linecap="round"/><path d="M7.5 27.6c4.2 1.2 10.6 1.2 14.8 0" stroke="#EA2D2E" stroke-width="2" stroke-linecap="round"/></svg>',
    ),
    "python": (
        "rgba(55,118,171,0.12)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><path d="M15.8 4.5c-4.5 0-4.2 2-4.2 2v2.1h4.3v.7H9.9s-3.4-.4-3.4 4.3c0 4.6 3 4.4 3 4.4h1.8v-2.1s-.1-3 2.9-3h4.9s2.7 0 2.7-2.7V7.3s.4-2.8-6-2.8Zm-2.4 1.6a.9.9 0 1 1 0 1.8.9.9 0 0 1 0-1.8Z" fill="#3776AB"/><path d="M16.2 27.5c4.5 0 4.2-2 4.2-2v-2.1h-4.3v-.7h6s3.4.4 3.4-4.3c0-4.6-3-4.4-3-4.4h-1.8v2.1s.1 3-2.9 3h-4.9s-2.7 0-2.7 2.7v2.9s-.4 2.8 6 2.8Zm2.4-1.6a.9.9 0 1 1 0-1.8.9.9 0 0 1 0 1.8Z" fill="#FFD43B"/></svg>',
    ),
    "cs": (
        "rgba(104,33,122,0.12)",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><polygon points="16,2 28,9 28,23 16,30 4,23 4,9" fill="#68217A"/><polygon points="16,2 28,9 28,23 16,16" fill="#511960"/><path d="M15 9.8a6.2 6.2 0 1 0 5.3 9.3l-2.6-1.5A3.1 3.1 0 1 1 17.7 14.4l2.6-1.5A6.2 6.2 0 0 0 15 9.8Z" fill="#fff"/><path d="M21.8 13.5h1.1l-.4 5h-1.1l.4-5Zm2.6 0h1.1l-.4 5H24l.4-5Zm-3.6 1.3h5.2v.9h-5.2v-.9Zm-.2 2h5.2v.9h-5.2v-.9Z" fill="#fff"/></svg>',
    ),
    "vb": (
        "#512BD4",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#512BD4"/><path d="M11.5 15h3.1l3.1 10.6L20.8 15h3l-4.6 14h-3.1l-4.6-14Zm13.8 0h5.4c2.6 0 4.2 1.2 4.2 3.3 0 1.5-.8 2.6-2.1 3 1.6.4 2.6 1.6 2.6 3.4 0 2.5-1.8 4.3-4.9 4.3h-5.2V15Zm3 5.5h2c1.1 0 1.8-.5 1.8-1.5s-.7-1.5-1.8-1.5h-2v3Zm0 6h2.3c1.3 0 2-.6 2-1.7s-.7-1.7-2-1.7h-2.3v3.4Z" fill="#fff"/></svg>',
    ),
    "ruby": (
        "rgba(204,52,45,0.12)",
        '<svg width="26" height="26" viewBox="0 0 32 32" fill="none"><polygon points="9,6 23,6 28,13 16,27 4,13" fill="#CC342D"/><polygon points="9,6 23,6 20,13 12,13" fill="#E65A50"/><polygon points="12,13 20,13 16,27" fill="#A81E1A"/></svg>',
    ),
    "fortran": (
        "#734F96",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#734F96"/><path d="M14 11h16v5.2h-2.8c-.4-1.8-1.4-2.6-3.6-2.6h-3.8v7.1h3.2c1.5 0 2.2-.6 2.6-2.1h2.3v6.8h-2.3c-.4-1.5-1.1-2.1-2.6-2.1h-3.2v6.6c0 1.1.6 1.5 2.4 1.6V33H14v-1.5c1.6-.1 2.2-.5 2.2-1.6V14.1c0-1.1-.6-1.5-2.2-1.6V11Z" fill="#fff"/></svg>',
    ),
    "haskell": (
        "#5E5086",
        '<svg width="28" height="28" viewBox="0 0 32 32" fill="none"><polygon points="3,25 9.5,16 3,7 7.4,7 13.9,16 7.4,25" fill="#B6A8E5"/><polygon points="9.2,25 15.7,16 9.2,7 13.6,7 26.6,25 22.2,25 17.9,19.1 13.6,25" fill="#fff"/><polygon points="21.4,14.8 29,14.8 29,12.2 19.6,12.2" fill="#B6A8E5"/><polygon points="24.2,18.8 29,18.8 29,16.2 22.4,16.2" fill="#B6A8E5"/></svg>',
    ),
    "apl": (
        "#1B7F4C",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#1B7F4C"/><path d="M22 10v24M14 20l8-10 8 10M15 30h14" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    ),
    "cobol": (
        "#00529B",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#00529B"/><path fill-rule="evenodd" clip-rule="evenodd" d="M10 13h24v18H10V13Zm4 4h4v2.5h-4V17Zm6 0h4v2.5h-4V17Zm6 0h4v2.5h-4V17Zm-12 5h10v2.5H14V22Zm12 0h4v2.5h-4V22Zm-12 4.5h6v2H14v-2Zm8 0h8v2h-8v-2Z" fill="#fff"/></svg>',
    ),
    "kotlin": (
        "#7F52FF",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><defs><linearGradient id="ktg" x1="0" y1="44" x2="44" y2="0" gradientUnits="userSpaceOnUse"><stop offset="0%" stop-color="#7F52FF"/><stop offset="55%" stop-color="#C711E1"/><stop offset="100%" stop-color="#E44857"/></linearGradient></defs><rect width="44" height="44" rx="12" fill="#1C1926"/><polygon points="11,11 33,11 22,22 33,33 11,33" fill="url(#ktg)"/></svg>',
    ),
    "zig": (
        "#F7A41D",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#F7A41D"/><path d="M12 15h17l-11 14h14l-3 4H12l11-14H9l3-4Z" fill="#111"/></svg>',
    ),
    "erlang": (
        "#A90533",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#A90533"/><path d="M29.8 26.8c-1.4 2.5-3.9 4.2-7.4 4.2-5.4 0-9.1-3.9-9.1-9.3 0-5.4 3.7-9.4 8.9-9.4 5.1 0 8.5 3.6 8.5 9.1v1.4H17.3c.3 3 2.3 4.9 5.3 4.9 2.2 0 3.7-.9 4.6-2.4l2.6 1.5Zm-12.4-7h9.2c-.3-2.5-1.9-4.3-4.5-4.3-2.6 0-4.3 1.7-4.7 4.3Z" fill="#fff"/></svg>',
    ),
    "lua": (
        "rgba(0,0,128,0.12)",
        '<svg width="30" height="30" viewBox="0 0 32 32" fill="none"><circle cx="15" cy="17" r="10.5" fill="#000080"/><circle cx="19.5" cy="12.5" r="3" fill="#fff"/><circle cx="26.5" cy="6.5" r="2.7" fill="#000080"/></svg>',
    ),
    "pascal": (
        "#1E4E8C",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#1E4E8C"/><polygon points="22,10 34,32 10,32" fill="none" stroke="#93C5FD" stroke-width="2" stroke-linejoin="round"/><path d="M18.5 29V16.5h4.8c2.6 0 4.2 1.4 4.2 3.7s-1.6 3.7-4.2 3.7h-2v5.1h-2.8Zm2.8-7.4h1.8c1 0 1.6-.5 1.6-1.4s-.6-1.4-1.6-1.4h-1.8v2.8Z" fill="#fff"/></svg>',
    ),
    "ada": (
        "#023E8A",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#023E8A"/><path d="M22 11l9.5 22h-3.6l-2-5h-7.8l-2 5h-3.6L22 11Zm0 6.5-2.7 7.1h5.4L22 17.5Z" fill="#fff"/></svg>',
    ),
    "prolog": (
        "#C94A29",
        '<svg width="44" height="44" viewBox="0 0 44 44" fill="none"><rect width="44" height="44" rx="12" fill="#C94A29"/><circle cx="15" cy="17" r="2.6" fill="#fff"/><circle cx="15" cy="27" r="2.6" fill="#fff"/><rect x="21" y="20.4" width="12" height="3.2" rx="1.6" fill="#fff"/></svg>',
    ),
    "pages": (
        "rgba(85,142,255,0.14)",
        '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#2563EB" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/></svg>',
    ),
}


def render_catalog_grid() -> str:
    cards = []
    for slug, code, name, flag, pkg, desc in LANG_CATALOG:
        bg, svg = LANG_ICONS.get(
            slug,
            ("rgba(0,113,227,0.1)", f'<span style="font:700 13px monospace;color:#0071e3">{html.escape(code)}</span>'),
        )
        cards.append(
            f'<a class="lang-card" href="/langs/{slug}">'
            f'<div class="lang-card-top">'
            f'<div class="lang-card-icon" style="background:{bg};" aria-hidden="true">{svg}</div>'
            f'<div class="lang-card-meta">'
            f'<span class="lang-code">{html.escape(code)}</span>'
            f'<span class="lang-flag">solid build {html.escape(flag)}</span>'
            f'</div></div>'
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
        '<a class="back" href="/quickstart">→ 5-Minute Quickstart</a><a class="back" href="/runtime/">← Solid Runtime Home</a>'
        if slug == "index"
        else f'<a class="back" href="/quickstart?lang={html.escape(slug)}">→ {html.escape(page_title.split()[0])} Quickstart</a><a class="back" href="/langs/">← All 22 Languages</a><a class="back" href="/runtime/">← Solid Runtime Home</a>'
    )

    qs_banner_html = ""
    reg_entry = REGISTRY_BY_SLUG.get(slug)
    if reg_entry:
        http_summary = html.escape(reg_entry.get("http_summary", ""))
        build_cmd = html.escape(reg_entry.get("build_cmd", ""))
        lang_name = html.escape(reg_entry.get("name", slug))
        qs_href = f"/quickstart?lang={html.escape(slug)}"
        qs_banner_html = (
            f'<div class="qs-lang-banner" style="margin:0 0 22px;padding:16px 18px;border:1px solid rgba(0,113,227,0.28);border-radius:12px;background:#f4f9ff;">'
            f'<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">'
            f'<div><strong style="color:#004085;font-size:14px;">HTTP Server Support (<code>wasi:http/incoming-handler@0.2.0</code>)</strong>'
            f'<p style="margin:6px 0 4px;font-size:14px;color:#1d1d1f;">{http_summary}</p>'
            f'<p style="margin:0;font-size:13px;color:#424245;">Quickstart build: <code>{build_cmd}</code></p></div>'
            f'<a href="{qs_href}" style="display:inline-flex;align-items:center;padding:8px 15px;border-radius:980px;background:#0071e3;color:#fff;font-weight:600;font-size:13px;text-decoration:none;white-space:nowrap;">Try {lang_name} in 5-min Quickstart &rarr;</a>'
            f'</div></div>\n'
        )
    elif slug == "index":
        qs_banner_html = (
            '<div class="qs-lang-banner" style="margin:0 0 22px;padding:16px 18px;border:1px solid rgba(0,113,227,0.28);border-radius:12px;background:#f4f9ff;">'
            '<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:12px;">'
            '<div><strong style="color:#004085;font-size:14px;">22 Languages + Grexie Pages — Verified End-to-End</strong>'
            '<p style="margin:6px 0 0;font-size:14px;color:#1d1d1f;">20 languages plus Grexie Pages export <code>wasi:http/incoming-handler@0.2.0</code> directly; APL and Prolog run through verified cross-language IR HTTP wrappers (<code>--link</code>).</p></div>'
            '<a href="/quickstart" style="display:inline-flex;align-items:center;padding:8px 15px;border-radius:980px;background:#0071e3;color:#fff;font-weight:600;font-size:13px;text-decoration:none;white-space:nowrap;">5-Minute Quickstart &rarr;</a>'
            '</div></div>\n'
        )

    return f"""<!doctype html>
<html lang="en-GB" id="top">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(page_title)} · Solid</title>
  <link rel="alternate" type="application/rss+xml" title="Solid Blog" href="https://solid.grexie.com/blog/rss.xml">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg?v=20270101e">
  <link rel="apple-touch-icon" href="/apple-touch-icon.png?v=20261224d">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="Solid Runtime">
  <meta property="og:title" content="{html.escape(page_title)} · Solid">
  <meta property="og:image" content="https://solid.grexie.com/og-image.png?v=20261224d">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:image" content="https://solid.grexie.com/og-image.png?v=20261224d">
  <link rel="alternate" type="text/markdown" href="{raw_href}">
  <link rel="stylesheet" href="/styles.css?v=20270101c">
  <link rel="stylesheet" href="/reader.css?v=20261224d">
  <script defer src="/lang-runner.js"></script>
  <script defer src="https://hello.grexie.com/support.js"></script>
</head>
<body class="reader">
  <a class="skip" href="#article">Skip to content</a>
  <header class="nav">
    <div class="nav-inner">
      <a class="brand" href="/">
        <img class="brand-mark-svg" src="/solid-mark.svg?v=20261224d" alt="" width="24" height="24">
        <span>Solid</span>
      </a>
      <a class="catalog" href="/quickstart">Quickstart</a>
      <a class="catalog" href="/langs/">Language Compilers</a>
      <a class="catalog" href="/blog/">Blog</a>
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
        {qs_banner_html}{meta_html}{article_html}
      </article>
    </div>
  </main>
  <footer class="measure">
    <a href="/quickstart">5-Minute Quickstart</a>
    <a href="/langs/">Solid Language Compilers (22 Languages + Grexie Pages)</a>
    <a href="/blog/">Solid Blog</a>
    <a href="/blog/rss.xml">RSS</a>
    <a href="/runtime/#playground">Live Metered Sandbox</a>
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
