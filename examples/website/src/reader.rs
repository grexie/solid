//! Reusable Markdown reader utilities: HTML escaping, strict URI validation,
//! hardened server-side LaTeX -> native HTML5 MathML rendering, and pure-Rust
//! syntax highlighting (zero client-side JS, strict-CSP safe).
//!
//! Designed to be copied verbatim alongside `blog.rs` into any Solid WASI
//! Preview 2 website (`grexie.com`, `solid.grexie.com`, etc.).

pub(crate) const CONTACT_LINK_SENTINEL: &str = "grexie-support:new-chat";
const CONTACT_DEFAULT_LABEL: &str = "Contact us";
const MAX_LATEX_BYTES: usize = 1024;

pub(crate) fn is_hello_mailto(url: &str) -> bool {
    url.trim().eq_ignore_ascii_case("mailto:hello@grexie.com")
}

pub(crate) fn is_contact_dest(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.eq_ignore_ascii_case(CONTACT_LINK_SENTINEL)
        || trimmed.eq_ignore_ascii_case("contact")
        || is_hello_mailto(trimmed)
}

pub(crate) fn render_contact_button(raw_label: &str) -> String {
    let trimmed = raw_label.trim();
    let label = if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("contact")
        || trimmed.eq_ignore_ascii_case("hello@grexie.com")
    {
        CONTACT_DEFAULT_LABEL
    } else {
        trimmed
    };
    format!(
        r#"<button type="button" class="blog-contact-btn" data-grexie-support-action="new-chat" aria-label="Start a new support chat for this page">{}</button>"#,
        escape(label)
    )
}

/// Replaces plain-text `hello@grexie.com` occurrences (case-insensitive) with a
/// support-chat button, returning `Some(html)` when at least one replacement occurred.
pub(crate) fn replace_hello_email_in_text(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let needle = "hello@grexie.com";
    if !lower.contains(needle) {
        return None;
    }
    let mut out = String::with_capacity(text.len() + 128);
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(needle) {
        let idx = pos + rel;
        let end = idx + needle.len();
        let prev_is_email_char = idx > 0 && text.as_bytes()[idx - 1].is_ascii_alphanumeric();
        let next_is_email_char = end < text.len() && text.as_bytes()[end].is_ascii_alphanumeric();
        if prev_is_email_char || next_is_email_char {
            out.push_str(&escape(&text[pos..end]));
        } else {
            out.push_str(&escape(&text[pos..idx]));
            out.push_str(&render_contact_button(CONTACT_DEFAULT_LABEL));
        }
        pos = end;
    }
    out.push_str(&escape(&text[pos..]));
    Some(out)
}

pub(crate) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Strictly validates a plain `mailto:<local>@<domain>` URI (no query headers,
/// whitespace, or control characters).
pub(crate) fn is_safe_mailto(url: &str) -> bool {
    let Some(addr) = url.strip_prefix("mailto:") else {
        return false;
    };
    if addr.is_empty() || addr.len() > 254 {
        return false;
    }
    let Some((local, domain)) = addr.split_once('@') else {
        return false;
    };
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
    {
        return false;
    }
    let local_ok = local
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    let domain_ok = domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    });
    local_ok && domain_ok
}

/// Repairs known `latex2mathml` 0.2.x malformed output:
/// - truncated closing tag `</mro>` -> `</mo>`
/// - unescaped `<` / `>` inside `<mo>` elements
/// - unescaped bare `&` (e.g. from `\And` / `\&` -> `<mi>&</mi>`) and non-XML `&lang;` / `&rang;`
fn repair_mathml(mml: &str) -> String {
    let fixed = mml
        .replace("</mro>", "</mo>")
        .replace("&lang;", "&#x27E8;")
        .replace("&rang;", "&#x27E9;");
    let mut pass1 = String::with_capacity(fixed.len() + 16);
    let mut rest = fixed.as_str();
    while let Some(idx) = rest.find("<mo") {
        let after_mo = &rest[idx + 3..];
        let next_ch = after_mo.as_bytes().first().copied();
        if !matches!(next_ch, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\n')) {
            pass1.push_str(&rest[..idx + 3]);
            rest = after_mo;
            continue;
        }
        pass1.push_str(&rest[..idx]);
        let Some(open_end) = rest[idx..].find('>') else {
            pass1.push_str(&rest[idx..]);
            rest = "";
            break;
        };
        let open_end = idx + open_end + 1;
        pass1.push_str(&rest[idx..open_end]);
        rest = &rest[open_end..];
        let Some(close_idx) = rest.find("</mo>") else {
            pass1.push_str(rest);
            rest = "";
            break;
        };
        let inner = &rest[..close_idx];
        for ch in inner.chars() {
            match ch {
                '<' => pass1.push_str("&lt;"),
                '>' => pass1.push_str("&gt;"),
                _ => pass1.push(ch),
            }
        }
        pass1.push_str("</mo>");
        rest = &rest[close_idx + 5..];
    }
    pass1.push_str(rest);

    // Escape any bare `&` that is not part of a valid XML 1.0 entity reference
    let mut out = String::with_capacity(pass1.len() + 8);
    let bytes = pass1.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let tail = &pass1[i + 1..];
            let valid_xml_entity = tail.starts_with("amp;")
                || tail.starts_with("lt;")
                || tail.starts_with("gt;")
                || tail.starts_with("quot;")
                || tail.starts_with("apos;")
                || is_valid_numeric_entity(tail);
            if valid_xml_entity {
                out.push('&');
            } else {
                out.push_str("&amp;");
            }
            i += 1;
        } else {
            let ch = pass1[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_valid_numeric_entity(after_amp: &str) -> bool {
    let Some(rest) = after_amp.strip_prefix('#') else {
        return false;
    };
    if let Some(hex) = rest.strip_prefix('x').or_else(|| rest.strip_prefix('X')) {
        let Some((digits, _)) = hex.split_once(';') else {
            return false;
        };
        !digits.is_empty() && digits.len() <= 6 && digits.bytes().all(|b| b.is_ascii_hexdigit())
    } else {
        let Some((digits, _)) = rest.split_once(';') else {
            return false;
        };
        !digits.is_empty() && digits.len() <= 7 && digits.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Pre-validates LaTeX spans before invoking `latex2mathml 0.2.x`:
/// - length cap (<= 1,024 bytes)
/// - nesting depth cap (<= 32 levels across `{...}`, `\left...\right`, `\begin...\end`)
/// - total recursive operator/macro cap (<= 32)
/// - bounded token count inside `\begin{...}` environments (<= 128 tokens) & matrix
///   separator cap (<= 48 `&` or `\\`) to prevent quadratic reallocation DoS
/// - exact-boundary `\middle` delimiter allow-list (excluding `\vert`/`\Vert`, prefix
///   collisions like `\middle\langlefoo`, and trailing primes) so `latex2mathml` never
///   hits `unimplemented!()`
fn is_safe_latex(latex: &str) -> bool {
    const MAX_NESTING_DEPTH: usize = 32;
    const MAX_RECURSIVE_OPS: usize = 32;
    const MAX_MATRIX_SEPS: usize = 48;
    const MAX_ENV_TOKENS: usize = 128;

    if latex.len() > MAX_LATEX_BYTES {
        return false;
    }
    let bytes = latex.as_bytes();
    let mut i = 0usize;
    let mut brace_depth = 0usize;
    let mut left_depth = 0usize;
    let mut env_depth = 0usize;
    let mut recursive_ops = 0usize;
    let mut matrix_seps = 0usize;
    let mut env_tokens = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if env_depth > 0 {
            env_tokens += 1;
            if env_tokens > MAX_ENV_TOKENS {
                return false;
            }
        }
        match bytes[i] {
            b'{' => {
                brace_depth += 1;
                if brace_depth + left_depth + env_depth > MAX_NESTING_DEPTH {
                    return false;
                }
                i += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                i += 1;
            }
            b'^' | b'_' => {
                recursive_ops += 1;
                if recursive_ops > MAX_RECURSIVE_OPS
                    || brace_depth + left_depth + env_depth + recursive_ops > MAX_NESTING_DEPTH * 2
                {
                    return false;
                }
                i += 1;
            }
            b'&' => {
                matrix_seps += 1;
                if matrix_seps > MAX_MATRIX_SEPS {
                    return false;
                }
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                if bytes[i] == b'\\' {
                    matrix_seps += 1;
                    if matrix_seps > MAX_MATRIX_SEPS {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                if bytes[i].is_ascii_alphabetic() {
                    let cmd_start = i;
                    while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                        i += 1;
                    }
                    let cmd = &latex[cmd_start..i];
                    match cmd {
                        "left" => {
                            left_depth += 1;
                            if brace_depth + left_depth + env_depth > MAX_NESTING_DEPTH {
                                return false;
                            }
                        }
                        "right" => {
                            left_depth = left_depth.saturating_sub(1);
                        }
                        "begin" => {
                            env_depth += 1;
                            recursive_ops += 1;
                            if brace_depth + left_depth + env_depth > MAX_NESTING_DEPTH
                                || recursive_ops > MAX_RECURSIVE_OPS
                            {
                                return false;
                            }
                        }
                        "end" => {
                            env_depth = env_depth.saturating_sub(1);
                        }
                        "sqrt" | "frac" | "binom" | "tbinom" | "dbinom" | "overset"
                        | "underset" | "overbrace" | "underbrace" | "overparen" | "underparen"
                        | "overbracket" | "underbracket" | "slashed" | "dot" | "ddot" | "bar"
                        | "hat" | "check" | "breve" | "acute" | "grave" | "tilde" | "vec"
                        | "overline" | "underline" | "widehat" | "widetilde"
                        | "overrightarrow" | "overleftarrow" | "mathrm" | "textit" | "mathit"
                        | "textbf" | "mathbf" | "bm" | "symbf" | "mathbb" | "mathfrak"
                        | "mathscr" | "mathsf" | "texttt" | "boldsymbol" => {
                            recursive_ops += 1;
                            if recursive_ops > MAX_RECURSIVE_OPS {
                                return false;
                            }
                        }
                        "middle" => {
                            recursive_ops += 1;
                            if recursive_ops > MAX_RECURSIVE_OPS {
                                return false;
                            }
                            let mut j = i;
                            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                                j += 1;
                            }
                            if j >= bytes.len() {
                                return false;
                            }
                            let after_delim = if matches!(
                                bytes[j],
                                b'|' | b'/' | b'(' | b')' | b'[' | b']'
                            ) {
                                j + 1
                            } else if bytes[j] == b'\\' {
                                let next = j + 1;
                                if next >= bytes.len() {
                                    return false;
                                }
                                if matches!(bytes[next], b'|' | b'{' | b'}') {
                                    next + 1
                                } else if bytes[next].is_ascii_alphabetic() {
                                    let d_start = next;
                                    let mut d_end = next;
                                    while d_end < bytes.len() && bytes[d_end].is_ascii_alphabetic()
                                    {
                                        d_end += 1;
                                    }
                                    let delim_cmd = &latex[d_start..d_end];
                                    if matches!(delim_cmd, "langle" | "rangle") {
                                        d_end
                                    } else {
                                        return false;
                                    }
                                } else {
                                    return false;
                                }
                            } else {
                                return false;
                            };
                            let mut k = after_delim;
                            while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                                k += 1;
                            }
                            if matches!(bytes.get(k), Some(b'\'')) {
                                return false;
                            }
                        }
                        _ => {}
                    }
                } else {
                    i += 1;
                }
            }
            _ => {
                let ch = latex[i..].chars().next().unwrap();
                i += ch.len_utf8();
            }
        }
    }
    true
}

pub(crate) fn render_mathml(raw_latex: &str, display: bool) -> String {
    if raw_latex.len() > MAX_LATEX_BYTES {
        return format!("<code>{}</code>", escape(raw_latex));
    }
    const UNDERSCORE_SENTINEL: &str = "ZZBLOGUNDERSCOREZZ";
    let normalized = raw_latex
        .replace("{,}", ",")
        .replace("\\,", " ")
        .replace("\\_", UNDERSCORE_SENTINEL);
    if !is_safe_latex(&normalized) {
        return format!("<code>{}</code>", escape(raw_latex));
    }
    let style = if display {
        latex2mathml::DisplayStyle::Block
    } else {
        latex2mathml::DisplayStyle::Inline
    };
    match latex2mathml::latex_to_mathml(&normalized, style) {
        Ok(mml) if !mml.contains("[PARSE ERROR") => {
            let restored = repair_mathml(&mml.replace(UNDERSCORE_SENTINEL, "_"));
            if display {
                format!("<span class=\"math-display\">{restored}</span>")
            } else {
                format!("<span class=\"math-inline\">{restored}</span>")
            }
        }
        _ => format!("<code>{}</code>", escape(raw_latex)),
    }
}

pub(crate) fn truncate_summary(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.chars().count() <= max_chars {
        if let Some(stripped) = trimmed.strip_suffix(':') {
            return format!("{stripped}.");
        }
        return trimmed.to_string();
    }
    let mut end = 0usize;
    let mut last_space = 0usize;
    for (count, (idx, ch)) in trimmed.char_indices().enumerate() {
        if count >= max_chars {
            break;
        }
        end = idx + ch.len_utf8();
        if ch == ' ' {
            last_space = idx;
        }
    }
    let cut = if last_space > end / 2 { last_space } else { end };
    let head = trimmed[..cut].trim_end_matches(|c: char| {
        matches!(c, ' ' | ',' | ';' | ':' | '-' | '—' | '–' | '(')
    });
    format!("{head}…")
}

/// Zero-dependency pure-Rust syntax highlighter producing compact `<span class="tok-*">` markup
/// (100% strict-CSP safe, zero runtime JS required, preserves plain `code.textContent` for Copy).
pub(crate) fn highlight_code(lang: &str, code: &str) -> String {
    let lang_l = lang.to_ascii_lowercase();
    match lang_l.as_str() {
        "forlica" | "for" | "solidity" | "sol" => highlight_clike(code, LangKind::Forlica),
        "ts" | "typescript" | "tsx" | "js" | "javascript" | "jsx" => {
            highlight_clike(code, LangKind::TypeScript)
        }
        "rust" | "rs" | "wit" => highlight_clike(code, LangKind::RustWit),
        "go" | "golang" => highlight_clike(code, LangKind::Go),
        "python" | "py" => highlight_python(code),
        "json" | "jsonc" => highlight_json(code),
        "bash" | "sh" | "shell" | "zsh" => highlight_shell(code),
        "yaml" | "yml" => highlight_yaml(code),
        "toml" | "ini" | "env" => highlight_config(code),
        _ => escape(code),
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum LangKind {
    Forlica,
    TypeScript,
    RustWit,
    Go,
}

fn push_tok(out: &mut String, cls: &str, text: &str) {
    out.push_str("<span class=\"tok-");
    out.push_str(cls);
    out.push_str("\">");
    out.push_str(&escape(text));
    out.push_str("</span>");
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_forlica_type(w: &str) -> bool {
    if matches!(
        w,
        "bool" | "uint" | "int" | "string" | "bytes" | "tag32" | "address" | "merkle20" | "zkProof"
    ) {
        return true;
    }
    if let Some(n) = w.strip_prefix("uint").or_else(|| w.strip_prefix("int")) {
        return n
            .parse::<u16>()
            .ok()
            .is_some_and(|v| (8..=256).contains(&v) && v % 8 == 0);
    }
    if let Some(n) = w.strip_prefix("bytes") {
        return n.parse::<u16>().ok().is_some_and(|v| (1..=32).contains(&v));
    }
    false
}

fn classify_ident(w: &str, kind: LangKind) -> Option<&'static str> {
    match kind {
        LangKind::Forlica => {
            if matches!(
                w,
                "contract"
                    | "abstract"
                    | "interface"
                    | "library"
                    | "function"
                    | "constructor"
                    | "modifier"
                    | "event"
                    | "error"
                    | "struct"
                    | "enum"
                    | "mapping"
                    | "shielded"
                    | "circuit"
                    | "external"
                    | "public"
                    | "internal"
                    | "private"
                    | "view"
                    | "pure"
                    | "payable"
                    | "virtual"
                    | "override"
                    | "returns"
                    | "return"
                    | "if"
                    | "else"
                    | "for"
                    | "while"
                    | "do"
                    | "break"
                    | "continue"
                    | "try"
                    | "catch"
                    | "unchecked"
                    | "using"
                    | "import"
                    | "from"
                    | "is"
                    | "memory"
                    | "storage"
                    | "calldata"
                    | "constant"
                    | "immutable"
                    | "indexed"
                    | "emit"
                    | "revert"
                    | "require"
                    | "assert"
                    | "delete"
                    | "type"
                    | "super"
                    | "this"
                    | "new"
                    | "pragma"
                    | "fallback"
                    | "receive"
            ) {
                Some("kw")
            } else if matches!(w, "true" | "false") {
                Some("num")
            } else if is_forlica_type(w) {
                Some("ty")
            } else if matches!(
                w,
                "msg"
                    | "block"
                    | "abi"
                    | "crypto"
                    | "custody"
                    | "zk"
                    | "sha3"
                    | "gasleft"
                    | "sload"
                    | "sstore"
                    | "delegatecall"
                    | "cloneContract"
                    | "initCloned"
                    | "merkleRoot"
            ) {
                Some("builtin")
            } else if w.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase()) {
                Some("ty")
            } else {
                None
            }
        }
        LangKind::TypeScript => {
            if matches!(
                w,
                "import"
                    | "export"
                    | "from"
                    | "const"
                    | "let"
                    | "var"
                    | "function"
                    | "async"
                    | "await"
                    | "return"
                    | "if"
                    | "else"
                    | "for"
                    | "of"
                    | "in"
                    | "while"
                    | "try"
                    | "catch"
                    | "throw"
                    | "new"
                    | "class"
                    | "interface"
                    | "type"
                    | "extends"
                    | "implements"
                    | "as"
                    | "typeof"
                    | "readonly"
                    | "break"
                    | "continue"
                    | "default"
            ) {
                Some("kw")
            } else if matches!(w, "true" | "false" | "null" | "undefined") {
                Some("num")
            } else if matches!(
                w,
                "console" | "process" | "Buffer" | "Promise" | "BigInt" | "Math" | "fetch"
            ) {
                Some("builtin")
            } else if w.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase()) {
                Some("ty")
            } else {
                None
            }
        }
        LangKind::RustWit => {
            if matches!(
                w,
                "pub"
                    | "fn"
                    | "let"
                    | "mut"
                    | "const"
                    | "static"
                    | "struct"
                    | "enum"
                    | "trait"
                    | "impl"
                    | "for"
                    | "in"
                    | "if"
                    | "else"
                    | "match"
                    | "while"
                    | "loop"
                    | "break"
                    | "continue"
                    | "return"
                    | "use"
                    | "mod"
                    | "async"
                    | "await"
                    | "where"
                    | "as"
                    | "type"
                    | "ref"
                    | "move"
                    | "unsafe"
                    | "extern"
                    | "package"
                    | "world"
                    | "interface"
                    | "record"
                    | "variant"
                    | "resource"
                    | "export"
                    | "import"
                    | "func"
                    | "result"
                    | "option"
                    | "list"
                    | "tuple"
            ) {
                Some("kw")
            } else if matches!(w, "true" | "false") {
                Some("num")
            } else if matches!(
                w,
                "u8" | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "usize"
                    | "i8"
                    | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "isize"
                    | "bool"
                    | "char"
                    | "str"
                    | "String"
                    | "Vec"
                    | "Option"
                    | "Result"
                    | "Arc"
                    | "Self"
                    | "self"
            ) || w.as_bytes().first().is_some_and(|b| b.is_ascii_uppercase())
            {
                Some("ty")
            } else {
                None
            }
        }
        LangKind::Go => {
            if matches!(
                w,
                "package"
                    | "import"
                    | "func"
                    | "var"
                    | "const"
                    | "type"
                    | "struct"
                    | "interface"
                    | "map"
                    | "chan"
                    | "go"
                    | "defer"
                    | "return"
                    | "if"
                    | "else"
                    | "for"
                    | "range"
                    | "switch"
                    | "case"
                    | "default"
                    | "select"
                    | "break"
                    | "continue"
            ) {
                Some("kw")
            } else if matches!(w, "true" | "false" | "nil") {
                Some("num")
            } else if matches!(
                w,
                "string"
                    | "bool"
                    | "byte"
                    | "rune"
                    | "error"
                    | "int"
                    | "int64"
                    | "uint64"
                    | "float64"
                    | "any"
            ) {
                Some("ty")
            } else {
                None
            }
        }
    }
}

fn highlight_clike(code: &str, kind: LangKind) -> String {
    let b = code.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut out = String::with_capacity(n * 2);
    while i < n {
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'/' {
            let start = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            push_tok(&mut out, "com", &code[start..i]);
            continue;
        }
        if b[i] == b'/' && i + 1 < n && b[i + 1] == b'*' {
            let start = i;
            i += 2;
            while i + 1 < n && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(n);
            push_tok(&mut out, "com", &code[start..i]);
            continue;
        }
        if kind == LangKind::Forlica && code[i..].starts_with("hex\"") {
            let start = i;
            i += 4;
            while i < n && b[i] != b'"' {
                i += 1;
            }
            if i < n {
                i += 1;
            }
            push_tok(&mut out, "str", &code[start..i]);
            continue;
        }
        if b[i] == b'"'
            || (b[i] == b'\'' && kind != LangKind::RustWit)
            || (b[i] == b'`' && matches!(kind, LangKind::TypeScript | LangKind::Go))
        {
            let q = b[i];
            let start = i;
            i += 1;
            while i < n {
                if q != b'`' && b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_tok(&mut out, "str", &code[start..i]);
            continue;
        }
        if b[i].is_ascii_digit() {
            let start = i;
            if b[i] == b'0' && i + 1 < n && (b[i + 1] == b'x' || b[i + 1] == b'X') {
                i += 2;
                while i < n && (b[i].is_ascii_hexdigit() || b[i] == b'_') {
                    i += 1;
                }
            } else {
                while i < n && (b[i].is_ascii_digit() || b[i] == b'_') {
                    i += 1;
                }
            }
            if kind == LangKind::TypeScript && i < n && b[i] == b'n' {
                i += 1;
            }
            push_tok(&mut out, "num", &code[start..i]);
            continue;
        }
        if is_ident_start(b[i]) {
            let start = i;
            while i < n && is_ident_cont(b[i]) {
                i += 1;
            }
            let word = &code[start..i];
            if let Some(cls) = classify_ident(word, kind) {
                push_tok(&mut out, cls, word);
            } else if i < n && (b[i] == b'(' || (kind == LangKind::RustWit && b[i] == b'!')) {
                push_tok(&mut out, "fn", word);
            } else {
                out.push_str(&escape(word));
            }
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        let end = i + ch.len_utf8();
        out.push_str(&escape(&code[i..end]));
        i = end;
    }
    out
}

fn highlight_python(code: &str) -> String {
    let b = code.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut out = String::with_capacity(n * 2);
    while i < n {
        if b[i] == b'#' {
            let start = i;
            while i < n && b[i] != b'\n' {
                i += 1;
            }
            push_tok(&mut out, "com", &code[start..i]);
            continue;
        }
        if b[i] == b'"' || b[i] == b'\'' {
            let q = b[i];
            let start = i;
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == q {
                    i += 1;
                    break;
                }
                i += 1;
            }
            push_tok(&mut out, "str", &code[start..i]);
            continue;
        }
        if b[i].is_ascii_digit() {
            let start = i;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'.') {
                i += 1;
            }
            push_tok(&mut out, "num", &code[start..i]);
            continue;
        }
        if is_ident_start(b[i]) {
            let start = i;
            while i < n && is_ident_cont(b[i]) {
                i += 1;
            }
            let w = &code[start..i];
            if matches!(
                w,
                "def"
                    | "class"
                    | "import"
                    | "from"
                    | "as"
                    | "return"
                    | "if"
                    | "elif"
                    | "else"
                    | "for"
                    | "in"
                    | "while"
                    | "with"
                    | "try"
                    | "except"
                    | "finally"
                    | "raise"
                    | "async"
                    | "await"
                    | "and"
                    | "or"
                    | "not"
                    | "is"
                    | "lambda"
                    | "yield"
                    | "pass"
                    | "break"
                    | "continue"
            ) {
                push_tok(&mut out, "kw", w);
            } else if matches!(w, "True" | "False" | "None") {
                push_tok(&mut out, "num", w);
            } else if i < n && b[i] == b'(' {
                push_tok(&mut out, "fn", w);
            } else {
                out.push_str(&escape(w));
            }
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        let end = i + ch.len_utf8();
        out.push_str(&escape(&code[i..end]));
        i = end;
    }
    out
}

fn highlight_json(code: &str) -> String {
    let b = code.as_bytes();
    let n = b.len();
    let mut i = 0;
    let mut out = String::with_capacity(n * 2);
    while i < n {
        if b[i] == b'"' {
            let start = i;
            i += 1;
            while i < n {
                if b[i] == b'\\' && i + 1 < n {
                    i += 2;
                    continue;
                }
                if b[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            let mut j = i;
            while j < n && b[j].is_ascii_whitespace() {
                j += 1;
            }
            let cls = if j < n && b[j] == b':' { "key" } else { "str" };
            push_tok(&mut out, cls, &code[start..i]);
            continue;
        }
        if b[i].is_ascii_digit() || (b[i] == b'-' && i + 1 < n && b[i + 1].is_ascii_digit()) {
            let start = i;
            i += 1;
            while i < n
                && (b[i].is_ascii_digit() || matches!(b[i], b'.' | b'e' | b'E' | b'+' | b'-'))
            {
                i += 1;
            }
            push_tok(&mut out, "num", &code[start..i]);
            continue;
        }
        if is_ident_start(b[i]) {
            let start = i;
            while i < n && is_ident_cont(b[i]) {
                i += 1;
            }
            let w = &code[start..i];
            if matches!(w, "true" | "false" | "null") {
                push_tok(&mut out, "kw", w);
            } else {
                out.push_str(&escape(w));
            }
            continue;
        }
        let ch = code[i..].chars().next().unwrap();
        let end = i + ch.len_utf8();
        out.push_str(&escape(&code[i..end]));
        i = end;
    }
    out
}

fn highlight_shell(code: &str) -> String {
    let mut out = String::with_capacity(code.len() * 2);
    for (li, line) in code.split('\n').enumerate() {
        if li > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            push_tok(&mut out, "com", line);
            continue;
        }
        let b = line.as_bytes();
        let n = b.len();
        let mut i = 0;
        let mut expect_cmd = true;
        while i < n {
            if b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
                push_tok(&mut out, "com", &line[i..]);
                break;
            }
            if b[i] == b'\'' || b[i] == b'"' {
                let q = b[i];
                let start = i;
                i += 1;
                while i < n {
                    if q == b'"' && b[i] == b'\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                push_tok(&mut out, "str", &line[start..i]);
                expect_cmd = false;
                continue;
            }
            if b[i] == b'$' {
                let start = i;
                i += 1;
                if i < n && b[i] == b'{' {
                    while i < n && b[i] != b'}' {
                        i += 1;
                    }
                    if i < n {
                        i += 1;
                    }
                } else {
                    while i < n && is_ident_cont(b[i]) {
                        i += 1;
                    }
                }
                push_tok(&mut out, "builtin", &line[start..i]);
                expect_cmd = false;
                continue;
            }
            if b[i] == b'-' && (i == 0 || b[i - 1].is_ascii_whitespace()) {
                let start = i;
                while i < n && !b[i].is_ascii_whitespace() && b[i] != b'=' {
                    i += 1;
                }
                push_tok(&mut out, "key", &line[start..i]);
                expect_cmd = false;
                continue;
            }
            if matches!(b[i], b'|' | b'&' | b';') {
                let start = i;
                i += 1;
                if i < n && b[i] == b[start] {
                    i += 1;
                }
                push_tok(&mut out, "kw", &line[start..i]);
                expect_cmd = true;
                continue;
            }
            if !b[i].is_ascii_whitespace() {
                let start = i;
                while i < n
                    && !b[i].is_ascii_whitespace()
                    && !matches!(b[i], b'|' | b'&' | b';' | b'"' | b'\'')
                {
                    i += 1;
                }
                let word = &line[start..i];
                if expect_cmd {
                    if matches!(
                        word,
                        "for" | "in" | "do" | "done" | "if" | "then" | "fi" | "export" | "set"
                    ) {
                        push_tok(&mut out, "kw", word);
                    } else if word.contains('=') && !word.starts_with("http") {
                        let (k, v) = word.split_once('=').unwrap();
                        push_tok(&mut out, "key", k);
                        out.push('=');
                        push_tok(&mut out, "str", v);
                    } else {
                        push_tok(&mut out, "fn", word);
                        expect_cmd = false;
                    }
                } else if word.starts_with("https://")
                    || word.starts_with("http://")
                    || word.starts_with("wss://")
                {
                    push_tok(&mut out, "ty", word);
                } else {
                    out.push_str(&escape(word));
                }
                continue;
            }
            let ch = line[i..].chars().next().unwrap();
            let end = i + ch.len_utf8();
            out.push_str(&escape(&line[i..end]));
            i = end;
        }
    }
    out
}

fn highlight_yaml(code: &str) -> String {
    let mut out = String::with_capacity(code.len() * 2);
    for (li, line) in code.split('\n').enumerate() {
        if li > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            push_tok(&mut out, "com", line);
        } else if trimmed == "---" || trimmed == "..." {
            push_tok(&mut out, "kw", line);
        } else if let Some((k, v)) = line.split_once(':') {
            if !k.trim().is_empty() && !k.contains('"') && !k.contains('\'') {
                push_tok(&mut out, "key", k);
                out.push(':');
                let vt = v.trim();
                if vt.starts_with('"') || vt.starts_with('\'') {
                    push_tok(&mut out, "str", v);
                } else if matches!(vt, "true" | "false" | "null")
                    || (!vt.is_empty() && vt.chars().all(|c| c.is_ascii_digit() || c == '_'))
                {
                    push_tok(&mut out, "num", v);
                } else {
                    out.push_str(&escape(v));
                }
            } else {
                out.push_str(&escape(line));
            }
        } else {
            out.push_str(&escape(line));
        }
    }
    out
}

fn highlight_config(code: &str) -> String {
    let mut out = String::with_capacity(code.len() * 2);
    for (li, line) in code.split('\n').enumerate() {
        if li > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            push_tok(&mut out, "com", line);
        } else if trimmed.starts_with('[') && trimmed.ends_with(']') {
            push_tok(&mut out, "kw", line);
        } else if let Some((k, v)) = line.split_once('=') {
            push_tok(&mut out, "key", k);
            out.push('=');
            let vt = v.trim();
            if vt.starts_with('"') || vt.starts_with('\'') {
                push_tok(&mut out, "str", v);
            } else if matches!(vt, "true" | "false")
                || (!vt.is_empty() && vt.chars().all(|c| c.is_ascii_digit() || c == '_'))
            {
                push_tok(&mut out, "num", v);
            } else {
                out.push_str(&escape(v));
            }
        } else {
            out.push_str(&escape(line));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailto_links_strictly_validated() {
        assert!(is_safe_mailto("mailto:hello@grexie.com"));
        assert!(is_safe_mailto("mailto:security@grexie.com"));
        assert!(!is_safe_mailto("mailto:bad?subject=x@grexie.com"));
        assert!(!is_safe_mailto("mailto:a@b.com?body=evil"));
        assert!(!is_safe_mailto("javascript:alert(1)"));
        assert!(!is_safe_mailto("mailto:nodomain"));
    }

    #[test]
    fn mathml_escapes_inequalities_and_repairs_mro() {
        let rendered = render_mathml("a < b", false);
        assert!(rendered.contains("&lt;"), "expected &lt; in {rendered}");
        assert!(!rendered.contains("<mo><</mo>"), "raw < inside <mo>: {rendered}");
        assert!(!rendered.contains("</mro>"), "truncated </mro>: {rendered}");

        let gt = render_mathml("x > y", false);
        assert!(gt.contains("&gt;"), "expected &gt; in {gt}");
        assert!(!gt.contains("<mo>></mo>"), "raw > inside <mo>: {gt}");

        let repaired =
            repair_mathml("<math><mrow><mo><</mo><mo stretchy=\"false\">></mro></mrow></math>");
        assert_eq!(
            repaired,
            "<math><mrow><mo>&lt;</mo><mo stretchy=\"false\">&gt;</mo></mrow></math>"
        );
    }

    #[test]
    fn mathml_hardening_blocks_panic_traps_and_dos() {
        for bad_middle in [
            r"\left( a \middle\vert b \right)",
            r"\left( a \middle\Vert b \right)",
            r"\left( a \middle\langlefoo b \right)",
            r"\left( a \middle\|' b \right)",
            r"\left( a \middle x b \right)",
        ] {
            let out = render_mathml(bad_middle, false);
            assert!(
                out.starts_with("<code>"),
                "unsafe \\middle must fall back safely: {bad_middle} -> {out}"
            );
        }

        let ok_middle = render_mathml(r"\left( a \middle| b \right)", false);
        assert!(ok_middle.contains("<math"), "safe \\middle| must render: {ok_middle}");

        let deep = format!("{}x{}", "{".repeat(500), "}".repeat(500));
        assert!(render_mathml(&deep, false).starts_with("<code>"));

        let sqrt_40 = format!("{}x", r"\sqrt".repeat(40));
        assert!(render_mathml(&sqrt_40, false).starts_with("<code>"));

        let mat_200 = format!(r"\begin{{matrix}}{}\end{{matrix}}", "a ".repeat(200));
        assert!(render_mathml(&mat_200, true).starts_with("<code>"));

        let mat_ok = r"\begin{matrix} a & b \\ c & d \end{matrix}";
        assert!(render_mathml(mat_ok, true).contains("<mtable"));

        let amp_out = render_mathml(r"\And \&", false);
        assert!(!amp_out.contains("<mi>&</mi>"));
        assert!(amp_out.contains("&amp;"));
    }

    #[test]
    fn syntax_highlighter_escapes_html_and_emits_tokens() {
        let rust = highlight_code("rust", "pub fn main() -> Result<(), String> { let x = \"<script>\"; }");
        assert!(rust.contains("tok-kw"));
        assert!(rust.contains("tok-fn"));
        assert!(rust.contains("&lt;script&gt;"));
        assert!(!rust.contains("<script>"));

        let yaml = highlight_code("yaml", "title: \"Hello\"\ndate: 2026-01-01\n# comment");
        assert!(yaml.contains("tok-key"));
        assert!(yaml.contains("tok-str"));
        assert!(yaml.contains("tok-com"));
    }
}
