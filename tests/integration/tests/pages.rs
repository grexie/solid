//! End-to-end integration tests for Grexie Pages (`solid build --pages` / `solid-pages-server`).
//!
//! Verifies every Grexie Pages capability against a real compiled `.solid` bundle served by
//! `solid-core::Supervisor::serve_http`:
//! - Core routing (`/index.md` -> `/`, `/folder.md` -> `/folder/`, `/folder2/index.md` -> `/folder2/`)
//! - Cascading CSS (`/index.css`, `/folder2/index.css`) and scoped chrome CSS (`header.css`, `sidebar.css`, `footer.css`)
//! - Layout fragments (`header.md`, `sidebar.md`, `footer.md`) with subdirectory replacement (`/mypage/footer.md`)
//! - Special Markdown expansions: YouTube, TikTok, Instagram stories/reels, `[login]`, and `[import ../../file.md]`
//! - Frontmatter `title:` (sets `<title>` + leading `<h1>`), `date:` (ISO date), `author:` + `/.authors.yml`
//!   (avatar, display name, social profiles, `/authors/<slug>`)
//! - Access control: `draft: true` (404 public, 200 logged-in with `DRAFT` bar) and `groups:` (403 unauthorized, 200 authorized)
//! - Taxonomy: `/.categories.yml` tree (`/engineering/wasm/`), `/.tags.yml` (`/tags/solid`, hiding unlisted tags),
//!   and custom category/tag page headers (`/engineering/wasm.md`, `/tags/solid.md`)
//! - WordPress-style admin bar + live editor (`GET /_pages/api/page`, `POST /_pages/api/save`) persisting to writable `/content` VFS

use sha2::{Digest, Sha256};
use solid_compiler::build_pages_bundle;
use solid_core::{
    EmbeddedFs, FsPolicy, MemFs, MeteringConfig, MountEntry, NetPolicy, SolidEngine, Supervisor,
    WorkerSpec,
};
use solid_pkg::load_solid_bundle_bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn pages_proxy_sig(secret: &str, user: &str, groups: &str) -> String {
    let mut key_block = [0u8; 64];
    let sb = secret.as_bytes();
    if sb.len() > 64 {
        key_block[..32].copy_from_slice(&Sha256::digest(sb));
    } else {
        key_block[..sb.len()].copy_from_slice(sb);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let msg = format!("proxy:{user}|{groups}");
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg.as_bytes());
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    hex::encode(outer.finalize())
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect to pages server");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    if let Some(b) = body {
        stream.write_all(b).await.unwrap();
    }

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let raw = String::from_utf8_lossy(&buf).into_owned();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grexie_pages_end_to_end_bundle_and_runtime() {
    let tmp = std::env::temp_dir().join(format!(
        "solid-pages-e2e-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let site_dir = tmp.join("site");
    std::fs::create_dir_all(site_dir.join("folder2")).unwrap();
    std::fs::create_dir_all(site_dir.join("mypage")).unwrap();
    std::fs::create_dir_all(site_dir.join("engineering")).unwrap();
    std::fs::create_dir_all(site_dir.join("tags")).unwrap();
    std::fs::create_dir_all(site_dir.join("a/b")).unwrap();
    std::fs::create_dir_all(site_dir.join("partials")).unwrap();

    // Taxonomy & Authors configuration
    std::fs::write(
        site_dir.join(".categories.yml"),
        "engineering:\n  title: Engineering\n  wasm:\n    title: WebAssembly\n    solid: Solid Runtime\n",
    )
    .unwrap();
    std::fs::write(
        site_dir.join(".tags.yml"),
        "solid: Solid\nrust: Rust\n",
    )
    .unwrap();
    std::fs::write(
        site_dir.join(".authors.yml"),
        "tim-grexie:\n  name: Tim Grexie\n  avatar: /images/tim.png\n  bio: Creator of Solid.\n  url: https://grexie.com\n  social:\n    github: https://github.com/grexie\n    x: grexie\n",
    )
    .unwrap();

    // Shared partial for `[import ../../partials/shared.md]`
    std::fs::write(
        site_dir.join("partials/shared.md"),
        "---\ntitle: Ignored Frontmatter\n---\n\nImported **shared** snippet from partial!\n",
    )
    .unwrap();

    // Root chrome + CSS
    std::fs::write(site_dir.join("index.css"), "body { --root-css: 1; }\n").unwrap();
    std::fs::write(site_dir.join("header.md"), "**Grexie Site** · [Home](/) · [login]\n").unwrap();
    std::fs::write(site_dir.join("header.css"), "a { font-weight: 700; }\n").unwrap();
    std::fs::write(site_dir.join("sidebar.md"), "- [Folder](/folder/)\n- [Folder2](/folder2/)\n").unwrap();
    std::fs::write(site_dir.join("sidebar.css"), "ul { list-style: none; }\n").unwrap();
    std::fs::write(site_dir.join("footer.md"), "Root Footer Marker\n").unwrap();
    std::fs::write(site_dir.join("footer.css"), "span { opacity: 0.8; }\n").unwrap();

    // Root index page
    std::fs::write(
        site_dir.join("index.md"),
        "---\ntitle: Welcome Home\ndate: 2026-12-23\nauthor: tim-grexie\ncategories: [engineering/wasm/solid]\ntags: [solid, hidden-tag]\n---\n\nHome body paragraph.\n",
    )
    .unwrap();

    // `/folder.md` -> `/folder/` with YouTube, TikTok, Instagram story & `[login]`
    std::fs::write(
        site_dir.join("folder.md"),
        "---\ntitle: Media Showcase\ndate: 2026-12-20\nauthor: tim-grexie\ncategories: [engineering/wasm]\ntags: [solid, rust]\n---\n\n![](https://www.youtube.com/watch?v=dQw4w9WgXcQ)\n\n![](https://www.tiktok.com/@solid/video/7123456789012345678)\n\n![](https://www.instagram.com/stories/grexie/1234567890123456789/)\n\nClick [login] to sign in.\n",
    )
    .unwrap();

    // `/folder2/index.md` + `/folder2/index.css`
    std::fs::write(site_dir.join("folder2/index.md"), "# Folder Two\n\nNested index page.\n").unwrap();
    std::fs::write(site_dir.join("folder2/index.css"), "body { --folder2-css: 2; }\n").unwrap();

    // `/mypage/` with custom `footer.md` replacing root footer for `/mypage/` and below
    std::fs::write(site_dir.join("mypage/index.md"), "# My Page\n").unwrap();
    std::fs::write(site_dir.join("mypage/footer.md"), "Custom MyPage Footer\n").unwrap();
    std::fs::write(site_dir.join("mypage/sub.md"), "# My Sub Page\n").unwrap();

    // `/a/b/nested.md` testing `[import ../../partials/shared.md]`
    std::fs::write(
        site_dir.join("a/b/nested.md"),
        "# Nested Import Test\n\nBefore import.\n\n[import ../../partials/shared.md]\n\nAfter import. Literal code: `[import ../../partials/shared.md]`.\n",
    )
    .unwrap();

    // Custom category header `/engineering/wasm.md` and custom tag header `/tags/solid.md`
    std::fs::write(
        site_dir.join("engineering/wasm.md"),
        "---\ntitle: WebAssembly Deep Dive\n---\n\nCustom category header intro for **WebAssembly**.\n",
    )
    .unwrap();
    std::fs::write(
        site_dir.join("tags/solid.md"),
        "# Everything Solid\n\nCustom tag header intro for `#solid`.\n",
    )
    .unwrap();

    // Access-controlled & draft pages
    std::fs::write(
        site_dir.join("secret.md"),
        "---\ntitle: Secret Specs\ngroups: [admin]\n---\n\nTop secret content.\n",
    )
    .unwrap();
    std::fs::write(
        site_dir.join("wip.md"),
        "---\ntitle: Work In Progress\ndraft: true\n---\n\nUnpublished draft body.\n",
    )
    .unwrap();

    // Build `.solid` bundle
    let bundle_path = tmp.join("site.solid");
    let summary = build_pages_bundle(&site_dir, Some(bundle_path.clone()), Some("test-site"), false, None)
        .expect("build_pages_bundle should succeed");
    assert!(summary.is_bundle);
    assert!(bundle_path.is_file());

    // Load `.solid` bundle and serve via Supervisor with writable `/content` MemFs alongside `/public`
    let raw_bundle = std::fs::read(&bundle_path).unwrap();
    let bundle = load_solid_bundle_bytes(&raw_bundle)
        .expect("load_solid_bundle_bytes")
        .expect("valid solid bundle");
    let entry_art = bundle.entry_artifact().expect("entry artifact");

    let engine = SolidEngine::new(MeteringConfig::unmetered()).unwrap();
    let supervisor = Supervisor::new_root(engine.clone());
    let component = engine
        .compile_component(&entry_art.component_bytes)
        .expect("compile pages-server component");

    let mut mounts = bundle.build_mount_entries();
    let writable_content = Arc::new(MemFs::new());
    mounts.push(MountEntry::new("/content", writable_content.clone(), false));
    // Simulate a BYO S3 bucket mounted at `/s3` serving arbitrary assets like `/my-page.png`,
    // `/diagram.svg`, and RFC 8615 `/.well-known/security.txt`
    let s3_bucket_fs = Arc::new(EmbeddedFs::from_files([
        (
            "my-page.png",
            b"\x89PNG\r\n\x1a\nFAKE_S3_PNG_BYTES".as_slice(),
        ),
        (
            "diagram.svg",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>".as_slice(),
        ),
        (
            ".well-known/security.txt",
            b"Contact: security@grexie.com\n".as_slice(),
        ),
    ]));
    mounts.push(MountEntry::new("/s3", s3_bucket_fs, true));

    let auth_secret = "test-pages-hmac-secret-0123456789abcdef";
    let spec = WorkerSpec::from_component(component)
        .with_env(vec![
            ("PAGES_AUTH_SECRET".to_string(), auth_secret.to_string()),
            ("PAGES_TRUST_PROXY_HEADERS".to_string(), "1".to_string()),
        ])
        .with_fs_policy(FsPolicy::MountTable(mounts))
        .with_net_policy(NetPolicy::Deny);

    let srv = supervisor
        .serve_http(spec, "127.0.0.1:0".parse().unwrap())
        .await
        .expect("start pages HTTP server");
    let addr = srv.local_addr();

    // 1. Root page: frontmatter title -> <title> & leading <h1>, ISO date, author avatar + name + socials,
    //    `header.md` with `[login]`, `sidebar.md`, `footer.md`, taxonomy pills hiding `hidden-tag`!
    let (st, _hdrs, body) = http_request(addr, "GET", "/", &[], None).await;
    assert_eq!(st, 200);
    assert!(body.contains("<title>Welcome Home</title>"), "body: {body}");
    assert!(body.contains("<h1 class=\"pages-title\">Welcome Home</h1>"), "body: {body}");
    assert!(body.contains("datetime=\"2026-12-23\""), "body: {body}");
    assert!(body.contains("article:published_time\" content=\"2026-12-23\""), "body: {body}");
    assert!(body.contains("/images/tim.png"), "author avatar missing");
    assert!(body.contains("Tim Grexie"), "author display name missing");
    assert!(body.contains("https://github.com/grexie"), "author github social missing");
    assert!(body.contains("https://x.com/grexie"), "author x social missing");
    assert!(body.contains("pages-login-btn"), "[login] button missing");
    assert!(body.contains("Root Footer Marker"), "root footer missing");
    assert!(body.contains("href=\"/tags/solid\""), "displayed tag missing");
    assert!(!body.contains("hidden-tag"), "hidden tag must not be displayed when /.tags.yml exists");

    // 2. `/folder.md` -> `/folder/` with YouTube, TikTok, Instagram story embeds & redirect `/folder` -> `/folder/`
    let (st, hdrs, _) = http_request(addr, "GET", "/folder", &[], None).await;
    assert_eq!(st, 308);
    assert!(hdrs.to_ascii_lowercase().contains("location: /folder/"));

    let (st, _, body) = http_request(addr, "GET", "/folder/", &[], None).await;
    assert_eq!(st, 200);
    assert!(body.contains("https://www.youtube-nocookie.com/embed/dQw4w9WgXcQ"), "YouTube embed missing");
    assert!(body.contains("https://www.tiktok.com/embed/v2/7123456789012345678"), "TikTok embed missing");
    assert!(body.contains("data-embed-provider=\"instagram-story\""), "Instagram story embed missing");
    assert!(body.contains("pages-login-btn"), "[login] missing on /folder/");

    // 3. Cascading CSS: `/folder2/index.css` appends after `/index.css`, and `header.css` is scoped
    let (st, _, css) = http_request(addr, "GET", "/folder2/index.css", &[], None).await;
    assert_eq!(st, 200);
    let root_pos = css.find("--root-css: 1").expect("root index.css missing");
    let sub_pos = css.find("--folder2-css: 2").expect("folder2 index.css missing");
    assert!(root_pos < sub_pos, "folder2/index.css must append after /index.css");

    let (st, _, hcss) = http_request(addr, "GET", "/header.css", &[], None).await;
    assert_eq!(st, 200);
    assert!(hcss.contains("@scope (.pages-header)"), "header.css must be scoped: {hcss}");

    // 4. Subdirectory footer replacement: `/mypage/` and `/mypage/sub/` use `/mypage/footer.md`
    let (st, _, mp_body) = http_request(addr, "GET", "/mypage/sub/", &[], None).await;
    assert_eq!(st, 200);
    assert!(mp_body.contains("Custom MyPage Footer"), "custom mypage footer missing");
    assert!(!mp_body.contains("Root Footer Marker"), "root footer should be replaced under /mypage/");

    // 5. `[import ../../partials/shared.md]` expands at current position, strips frontmatter, skips inline code
    let (st, _, imp_body) = http_request(addr, "GET", "/a/b/nested/", &[], None).await;
    assert_eq!(st, 200);
    assert!(imp_body.contains("Imported <strong>shared</strong> snippet from partial!"), "import failed: {imp_body}");
    assert!(!imp_body.contains("Ignored Frontmatter"), "imported frontmatter should be stripped");
    assert!(imp_body.contains("<code>[import ../../partials/shared.md]</code>"), "inline code import must not expand");

    // 6. Categories tree (`/engineering/wasm`) with custom header `/engineering/wasm.md`
    let (st, _, cat_body) = http_request(addr, "GET", "/engineering/wasm", &[], None).await;
    assert_eq!(st, 200);
    assert!(cat_body.contains("data-taxonomy-header=\"engineering/wasm.md\""), "custom category header missing: {cat_body}");
    assert!(cat_body.contains("WebAssembly Deep Dive"), "category header title missing");
    assert!(cat_body.contains("Custom category header intro"), "category header body missing");
    assert!(cat_body.contains("href=\"/engineering/wasm/solid/\""), "subcategory link missing");
    assert!(cat_body.contains("Welcome Home"), "descendant page missing in category listing");

    // 7. Tags (`/tags/solid`) with custom header `/tags/solid.md`
    let (st, _, tag_body) = http_request(addr, "GET", "/tags/solid", &[], None).await;
    assert_eq!(st, 200);
    assert!(tag_body.contains("data-taxonomy-header=\"tags/solid.md\""), "custom tag header missing: {tag_body}");
    assert!(tag_body.contains("Everything Solid"), "tag header heading missing");
    assert!(tag_body.contains("Welcome Home"), "tagged page missing");
    assert!(tag_body.contains("Media Showcase"), "second tagged page missing");

    // 8. Author page (`/authors/tim-grexie`) with avatar, display name, bio, social profiles & authored pages
    let (st, _, auth_body) = http_request(addr, "GET", "/authors/tim-grexie", &[], None).await;
    assert_eq!(st, 200);
    assert!(auth_body.contains("Tim Grexie"), "author name missing");
    assert!(auth_body.contains("/images/tim.png"), "author avatar missing");
    assert!(auth_body.contains("Creator of Solid."), "author bio missing");
    assert!(auth_body.contains("https://github.com/grexie"), "author github missing");
    assert!(auth_body.contains("https://x.com/grexie"), "author x missing");
    assert!(auth_body.contains("Welcome Home"), "authored page missing");

    // 9. Access control: `draft: true` (404 public, 200 logged-in) and `groups: [admin]` (403 unauthorized, 200 admin)
    //    Forged/unsigned proxy headers & cookies MUST be rejected, and `/login` MUST return 403 unless PAGES_DEV_LOGIN=1!
    let (st, _, _) = http_request(addr, "GET", "/login", &[], None).await;
    assert_eq!(st, 403, "/login must be disabled unless PAGES_DEV_LOGIN=1");
    let (st, _, _) = http_request(addr, "GET", "/wip/", &[], None).await;
    assert_eq!(st, 404, "draft must return 404 to public");
    let (st, _, _) = http_request(
        addr,
        "GET",
        "/wip/",
        &[("x-pages-user", "forged"), ("x-pages-groups", "admin")],
        None,
    )
    .await;
    assert_eq!(st, 404, "unsigned proxy headers must be rejected");
    let (st, _, _) = http_request(
        addr,
        "GET",
        "/wip/",
        &[("cookie", "pages_session=forged|admin")],
        None,
    )
    .await;
    assert_eq!(st, 404, "unsigned session cookie must be rejected");

    let alice_sig = pages_proxy_sig(auth_secret, "alice", "editors");
    let (st, _, draft_logged_in) = http_request(
        addr,
        "GET",
        "/wip/",
        &[
            ("x-pages-user", "alice"),
            ("x-pages-groups", "editors"),
            ("x-pages-auth-sig", &alice_sig),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200, "draft must be visible to authenticated users");
    assert!(draft_logged_in.contains("pab-draft"), "admin bar DRAFT pill missing");

    let (st, _, _) = http_request(addr, "GET", "/secret/", &[], None).await;
    assert_eq!(st, 403, "groups-restricted page must return 403 to public");
    let bob_sig = pages_proxy_sig(auth_secret, "bob", "viewers");
    let (st, _, _) = http_request(
        addr,
        "GET",
        "/secret/",
        &[
            ("x-pages-user", "bob"),
            ("x-pages-groups", "viewers"),
            ("x-pages-auth-sig", &bob_sig),
        ],
        None,
    )
    .await;
    assert_eq!(st, 403, "groups-restricted page must return 403 to non-member");
    let tim_sig = pages_proxy_sig(auth_secret, "tim", "admin");
    let (st, _, secret_ok) = http_request(
        addr,
        "GET",
        "/secret/",
        &[
            ("x-pages-user", "tim"),
            ("x-pages-groups", "admin"),
            ("x-pages-auth-sig", &tim_sig),
        ],
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert!(secret_ok.contains("Top secret content."));

    // 10. WordPress-style admin bar + live save to writable `/content` VFS
    //     First verify path traversal & dotfile paths are rejected on BOTH GET & POST API endpoints!
    for bad_path in ["../secret", "/.env", "//etc/passwd", "a/./b"] {
        let (st, _, _) = http_request(
            addr,
            "GET",
            &format!("/_pages/api/page?path={bad_path}"),
            &[
                ("x-pages-user", "tim"),
                ("x-pages-groups", "admin"),
                ("x-pages-auth-sig", &tim_sig),
            ],
            None,
        )
        .await;
        assert_eq!(st, 400, "GET /_pages/api/page must reject bad path '{bad_path}'");

        let bad_save = format!(r#"{{"path":"{bad_path}","markdown":"pwned"}}"#);
        let (st, _, _) = http_request(
            addr,
            "POST",
            "/_pages/api/save",
            &[
                ("x-pages-user", "tim"),
                ("x-pages-groups", "admin"),
                ("x-pages-auth-sig", &tim_sig),
                ("content-type", "application/json"),
            ],
            Some(bad_save.as_bytes()),
        )
        .await;
        assert_eq!(st, 400, "POST /_pages/api/save must reject bad path '{bad_path}'");
    }

    // Plain viewer MUST receive 403 Forbidden on POST /_pages/api/save (SOLID-020).
    let (st_viewer_save, _, _) = http_request(
        addr,
        "POST",
        "/_pages/api/save",
        &[
            ("x-pages-user", "bob"),
            ("x-pages-groups", "viewers"),
            ("x-pages-auth-sig", &bob_sig),
            ("content-type", "application/json"),
        ],
        Some(br#"{"path":"/folder2/","markdown":"unauthorized edit"}"#),
    )
    .await;
    assert_eq!(
        st_viewer_save, 403,
        "plain viewer must get 403 Forbidden on POST /_pages/api/save (SOLID-020)"
    );

    let save_payload = r#"{"path":"/folder2/","markdown":"---\ntitle: Live Edited Folder Two\ndate: 2026-12-24\nauthor: tim-grexie\n---\n\nEdited via **WordPress-style** admin bar! <script>alert(1)</script> [import /.categories.yml] [import /secret.md]"}"#;
    let (st, _, save_resp) = http_request(
        addr,
        "POST",
        "/_pages/api/save",
        &[
            ("x-pages-user", "tim"),
            ("x-pages-groups", "admin"),
            ("x-pages-auth-sig", &tim_sig),
            ("content-type", "application/json"),
        ],
        Some(save_payload.as_bytes()),
    )
    .await;
    assert_eq!(st, 200, "admin save failed: {save_resp}");
    assert!(save_resp.contains("\"ok\":true"), "save resp: {save_resp}");

    let (st, _, updated_body) = http_request(addr, "GET", "/folder2/", &[], None).await;
    assert_eq!(st, 200);
    assert!(updated_body.contains("Live Edited Folder Two"), "live edit not reflected: {updated_body}");
    assert!(updated_body.contains("Edited via <strong>WordPress-style</strong> admin bar!"));
    assert!(
        !updated_body.contains("<script>alert(1)</script>"),
        "stored XSS <script> must be sanitized (SOLID-020): {updated_body}"
    );
    assert!(
        !updated_body.contains("Top secret content."),
        "[import /secret.md] must enforce can_view_page ACL for public viewer (SOLID-020)"
    );
    assert!(
        !updated_body.contains("Solid Runtime"),
        "[import /.categories.yml] dotfile import must be blocked (SOLID-020)"
    );

    // 11. Arbitrary static asset `/my-page.png` and sandboxed `/diagram.svg` streamed from S3 mount
    let (st, png_hdrs, png_body) = http_request(addr, "GET", "/my-page.png", &[], None).await;
    assert_eq!(st, 200, "S3 static asset failed: {png_hdrs}");
    assert!(
        png_hdrs.to_ascii_lowercase().contains("content-type: image/png"),
        "expected image/png header: {png_hdrs}"
    );
    assert!(
        png_hdrs.to_ascii_lowercase().contains("x-content-type-options: nosniff"),
        "expected nosniff header: {png_hdrs}"
    );
    assert!(png_body.contains("FAKE_S3_PNG_BYTES"), "S3 PNG bytes mismatch");

    let (st, svg_hdrs, _) = http_request(addr, "GET", "/diagram.svg", &[], None).await;
    assert_eq!(st, 200);
    assert!(svg_hdrs.to_ascii_lowercase().contains("content-security-policy: sandbox"));
    assert!(svg_hdrs.to_ascii_lowercase().contains("x-content-type-options: nosniff"));

    // RFC 8615 `/.well-known/` is allowed while all other dotfiles return 404
    let (st, _, wk_body) = http_request(addr, "GET", "/.well-known/security.txt", &[], None).await;
    assert_eq!(st, 200, "/.well-known/security.txt must be served");
    assert!(wk_body.contains("security@grexie.com"));

    // 12. Dotfiles must NEVER be served (`404 Not Found`)
    for dotpath in ["/.categories.yml", "/.tags.yml", "/.authors.yml", "/.env", "/sub/.hidden"] {
        let (st, _, _) = http_request(addr, "GET", dotpath, &[], None).await;
        assert_eq!(st, 404, "dotfile {dotpath} must return 404");
    }

    srv.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn grexie_pages_solid_plugin_discovery_csolid_cache_and_execution() {
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let solid_bin = workspace_root.join("target/debug/solid");
    let pages_plugin = workspace_root.join("target/debug/pages.solid-plugin");
    if !solid_bin.is_file() || !pages_plugin.is_file() {
        panic!(
            "expected '{}' and '{}' to exist; run ./scripts/build-lang-plugins.sh",
            solid_bin.display(),
            pages_plugin.display()
        );
    }

    let tmp = std::env::temp_dir().join(format!(
        "solid-pages-plugin-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cache_dir = tmp.join("csolid-cache");
    let site_dir = tmp.join("site");
    std::fs::create_dir_all(&site_dir).unwrap();
    std::fs::write(
        site_dir.join("index.md"),
        "---\ntitle: Plugin Built Site\n---\n\nBuilt by `pages.solid-plugin`!\n",
    )
    .unwrap();
    let out1 = tmp.join("site1.solid");
    let out2 = tmp.join("site2.solid");

    // 1. Fast startup discovery (`solid plugins` lists `solid-pages` as `csolid=lazy`)
    let list_out = std::process::Command::new(&solid_bin)
        .args(["plugins"])
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .output()
        .expect("run solid plugins");
    assert!(list_out.status.success());
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        list_str.contains("solid-pages [pages-host]") && list_str.contains("csolid=lazy"),
        "expected solid-pages lazy discovery, got:\n{list_str}"
    );
    assert!(
        !cache_dir.exists() || std::fs::read_dir(&cache_dir).unwrap().count() == 0,
        "discovery must NOT compile .csolid cache"
    );

    // 2. First `solid build --pages` compiles `pages.solid-plugin` on demand & caches `.csolid` in tmp
    let b1 = std::process::Command::new(&solid_bin)
        .args(["build", "--pages", site_dir.to_str().unwrap(), "-o", out1.to_str().unwrap()])
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .output()
        .expect("run first solid build --pages");
    assert!(
        b1.status.success(),
        "first build failed: {}",
        String::from_utf8_lossy(&b1.stderr)
    );
    let b1_str = String::from_utf8_lossy(&b1.stdout);
    assert!(
        b1_str.contains("host=pages.solid-plugin (csolid-compiled)"),
        "expected csolid-compiled on first run, got:\n{b1_str}"
    );
    assert!(out1.is_file());

    // 3. Second `solid build --pages` hits the `.csolid` cache in tmp!
    let b2 = std::process::Command::new(&solid_bin)
        .args(["build", "--pages", site_dir.to_str().unwrap(), "-o", out2.to_str().unwrap()])
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .output()
        .expect("run second solid build --pages");
    assert!(b2.status.success());
    let b2_str = String::from_utf8_lossy(&b2.stdout);
    assert!(
        b2_str.contains("host=pages.solid-plugin (csolid-hit)"),
        "expected csolid-hit on second run, got:\n{b2_str}"
    );
    assert!(out2.is_file());

    let _ = std::fs::remove_dir_all(&tmp);
}
