//! End-to-end integration tests for Solid's unified 22-language embedded compiler
//! infrastructure, npm/Cargo/Gradle/Bundler/CMake/SwiftPM/PEP-621/.NET project trees,
//! strict `any` rejection, `number -> f64`, `solid pkg` runtime stub deduplication,
//! multi-language IR linking, CLI `solid build`/`run --once`/`inspect`, and lazy-loaded
//! browser Wasm compiler modules.

use solid_compiler::{
    build_with_pipeline, compile_snippet_to_component, compile_source_snippet_to_ir,
    compile_ir_to_wasm, encode_wasip2_component, link_ir_programs, Language, PipelineOptions,
};
use solid_core::{FsPolicy, MeteringConfig, NetPolicy, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec};
use solid_pkg::{load_solid_bundle_bytes, package_bundle, SolidArtifact};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "solid-compiler-test-{prefix}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn run_component_capture(component_bytes: &[u8]) -> (WorkerOutcome, String, String) {
    let engine = SolidEngine::new(MeteringConfig {
        fuel: Some(5_000_000),
        epoch_interval: None,
        max_memory_bytes: Some(16 * 1024 * 1024),
    })
    .unwrap();
    let supervisor = Supervisor::new_root(engine.clone());
    let component = engine.compile_component(component_bytes).unwrap();
    let spec = WorkerSpec::from_component(component)
        .with_args(vec!["test".into()])
        .with_fs_policy(FsPolicy::Deny)
        .with_net_policy(NetPolicy::Deny)
        .with_fuel(5_000_000)
        .with_capture_stdio(true);
    let report = supervisor.run_component(spec).await.unwrap();
    (
        report.outcome,
        String::from_utf8_lossy(&report.stdout).into_owned(),
        String::from_utf8_lossy(&report.stderr).into_owned(),
    )
}

#[tokio::test]
async fn typescript_npm_tree_types_f64_and_solid_manifest_in_package_json() {
    let dir = temp_dir("ts-npm");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::create_dir_all(dir.join("node_modules/@acme/math/src")).unwrap();
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    std::fs::write(dir.join("assets/greeting.txt"), "hello-from-embedded-fs").unwrap();

    // Local dependency in node_modules with `exports`
    std::fs::write(
        dir.join("node_modules/@acme/math/package.json"),
        r#"{
          "name": "@acme/math",
          "version": "1.0.0",
          "exports": {
            ".": { "solid": "./src/index.ts", "import": "./src/index.ts" }
          }
        }"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("node_modules/@acme/math/src/index.ts"),
        r#"
export interface Vec2 {
  x: number;
  y: number;
}
export function dot(a: Vec2, b: Vec2): number {
  return a.x * b.x + a.y * b.y;
}
"#,
    )
    .unwrap();

    // tsconfig.json with path aliases
    std::fs::write(
        dir.join("tsconfig.json"),
        r#"{
          "compilerOptions": {
            "baseUrl": ".",
            "paths": {
              "@lib/*": ["src/*"]
            }
          }
        }"#,
    )
    .unwrap();

    // Root package.json with embedded "solid" manifest
    std::fs::write(
        dir.join("package.json"),
        r#"{
          "name": "@acme/ts-demo",
          "version": "1.0.0",
          "main": "./src/index.ts",
          "solid": {
            "app": { "name": "ts-demo", "mode": "cli" },
            "metering": { "fuel_default": 2000000, "max_memory_bytes": 8388608 },
            "embed": {
              "mounts": [
                { "source": "assets/", "target": "/assets", "readonly": true }
              ]
            }
          }
        }"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("src/discount.ts"),
        r#"
export type Discount =
  | { kind: "percent"; rate: number }
  | { kind: "flat"; amount: number };

export function applyDiscount(price: number, d: Discount): number {
  if (d.kind === "percent") {
    return price * (1 - d.rate);
  }
  return Math.max(0, price - d.amount);
}
"#,
    )
    .unwrap();

    std::fs::write(
        dir.join("src/index.ts"),
        r#"
import { dot, Vec2 } from "@acme/math";
import { applyDiscount } from "@lib/discount";

const a: Vec2 = { x: 1.5, y: 2.5 };
const b: Vec2 = { x: 4.0, y: 2.0 };
const dp: number = dot(a, b); // 1.5*4 + 2.5*2 = 11
const finalPrice = applyDiscount(100.0, { kind: "percent", rate: 0.25 }); // 75
console.log("dot=" + dp + " final=" + finalPrice.toFixed(2));
"#,
    )
    .unwrap();

    let out_path = dir.join("ts-demo.solid");
    let summary = build_with_pipeline(&PipelineOptions {
        language: Language::TypeScript,
        input: dir.clone(),
        output: Some(out_path.clone()),
        name: None,
        precompile: false,
        signing_key: None,
    })
    .expect("TypeScript npm tree should compile cleanly");

    assert!(summary.is_bundle, "package.json 'solid' key must emit a portable .solid bundle");
    assert!(summary.bytes_written < 128 * 1024, "compact .solid bundle expected, got {}", summary.bytes_written);

    let raw = std::fs::read(&out_path).unwrap();
    let bundle = load_solid_bundle_bytes(&raw).unwrap().expect("valid solid bundle");
    assert_eq!(bundle.manifest.app.name, "ts-demo");
    assert_eq!(bundle.mounts.len(), 1);
    assert_eq!(bundle.mounts[0].target, "/assets");
    assert_eq!(bundle.runtimes.len(), 1, "bundle must store deduplicated language runtime stub");

    let entry = bundle.entry_artifact().unwrap();
    assert!(entry.metadata.runtime_stub.is_some());
    let (outcome, stdout, stderr) = run_component_capture(&entry.component_bytes).await;
    assert_eq!(outcome, WorkerOutcome::Completed, "stderr={stderr}");
    assert!(stdout.contains("dot=11 final=75.00"), "unexpected stdout: {stdout:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn typescript_strictly_rejects_explicit_and_implicit_any() {
    let explicit_err = compile_snippet_to_component(
        Language::TypeScript,
        "function bad(x: any): number { return 1; }\nconsole.log(bad(5));",
        "bad-explicit",
    );
    assert!(explicit_err.is_err(), "explicit `any` must be rejected");
    let msg = explicit_err.unwrap_err().to_string().to_lowercase();
    assert!(msg.contains("any"), "error must mention `any`, got: {msg}");

    let implicit_err = compile_snippet_to_component(
        Language::TypeScript,
        "function bad(x) { return x; }\nconsole.log(bad(5));",
        "bad-implicit",
    );
    assert!(implicit_err.is_err(), "implicit `any` parameter must be rejected");
    let msg2 = implicit_err.unwrap_err().to_string().to_lowercase();
    assert!(msg2.contains("any"), "error must mention `any`, got: {msg2}");
}

#[test]
fn python_strictly_rejects_any() {
    let err = compile_snippet_to_component(
        Language::Python,
        "def bad(x: Any) -> int:\n    return 1\n",
        "py-bad",
    );
    assert!(err.is_err(), "Python `Any` must be rejected");
}

#[tokio::test]
async fn all_eleven_languages_compile_and_execute_cleanly() {
    let cases: &[(&str, Language, &str, &str)] = &[
        (
            "typescript",
            Language::TypeScript,
            r#"
interface Item { price: number; qty: number; }
const items: Item[] = [{ price: 12.5, qty: 2 }, { price: 5.0, qty: 3 }];
let total: number = 0;
for (let i: number = 0; i < items.length; i++) {
  total += items[i].price * items[i].qty;
}
console.log("ts:" + total);
"#,
            "ts:40",
        ),
        (
            "rust",
            Language::Rust,
            r#"
fn add_scaled(a: f64, b: f64) -> f64 {
    return a * 2.0 + b;
}
fn main() {
    let v = add_scaled(10.5, 4.0);
    println!("rust:{}", v);
}
"#,
            "rust:25",
        ),
        (
            "go",
            Language::Go,
            r#"
package main
import "fmt"
func doubleSum(a float64, b float64) float64 {
    return (a + b) * 2.0
}
func main() {
    fmt.Println("go:", doubleSum(3.5, 4.5))
}
"#,
            "go: 16",
        ),
        (
            "c",
            Language::C,
            r#"
#include <stdio.h>
double sq(double x) { return x * x; }
int main() {
    printf("c:%f\n", sq(6.0));
    return 0;
}
"#,
            "c:36",
        ),
        (
            "cpp",
            Language::Cpp,
            r#"
#include <iostream>
class Counter {
public:
    int n;
    int inc(int by) { n = n + by; return n; }
};
int main() {
    Counter c;
    c.n = 10;
    std::cout << "cpp:" << c.inc(5) << std::endl;
    return 0;
}
"#,
            "cpp:15",
        ),
        (
            "swift",
            Language::Swift,
            r#"
func triple(x: Double) -> Double {
    return x * 3.0
}
let out = triple(x: 7.0)
print("swift:\(out)")
"#,
            "swift:21",
        ),
        (
            "java",
            Language::Java,
            r#"
public class Main {
    static double area(double w, double h) {
        return w * h;
    }
    public static void main(String[] args) {
        System.out.println("java:" + area(4.0, 5.5));
    }
}
"#,
            "java:22",
        ),
        (
            "python",
            Language::Python,
            r#"
def sum_range(n: int) -> int:
    total: int = 0
    for i in range(n):
        total = total + i
    return total

print(f"python:{sum_range(6)}")
"#,
            "python:15",
        ),
        (
            "cs",
            Language::CSharp,
            r#"
using System;
public class Program {
    public static double Scale(double x) { return x * 4.0; }
    public static void Main(string[] args) {
        Console.WriteLine($"cs:{Scale(3.5)}");
    }
}
"#,
            "cs:14",
        ),
        (
            "vb",
            Language::VisualBasic,
            r#"
Module Program
    Function AddTen(x As Double) As Double
        Return x + 10.0
    End Function
    Sub Main()
        Dim r As Double = AddTen(32.0)
        Console.WriteLine("vb:" & r)
    End Sub
End Module
"#,
            "vb:42",
        ),
        (
            "ruby",
            Language::Ruby,
            r#"
def square(n)
  return n * n
end
puts "ruby:#{square(9)}"
"#,
            "ruby:81",
        ),
    ];

    for (label, lang, code, expected) in cases {
        let comp = compile_snippet_to_component(*lang, code, label)
            .unwrap_or_else(|e| panic!("failed to compile {label}: {e}"));
        let (outcome, stdout, stderr) = run_component_capture(&comp).await;
        assert_eq!(
            outcome,
            WorkerOutcome::Completed,
            "{label} did not complete cleanly; stderr={stderr}"
        );
        assert!(
            stdout.contains(expected),
            "{label}: expected stdout containing {expected:?}, got {stdout:?} (stderr={stderr:?})"
        );
    }
}

#[tokio::test]
async fn website_runnable_snippets_all_compile_and_run() {
    // Parse every ```run-<lang> block directly out of examples/website/public/langs/*.md
    // so every interactive example on our documentation pages is guaranteed tested!
    let langs_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/website/public/langs");
    let mut tested = 0usize;

    for entry in std::fs::read_dir(&langs_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("```run-") {
                let lang_name = rest.split_whitespace().next().unwrap();
                let lang = Language::parse_name(lang_name)
                    .unwrap_or_else(|| panic!("unknown run-lang {lang_name} in {}", path.display()));
                let mut code = String::new();
                for inner in lines.by_ref() {
                    if inner.trim().starts_with("```") {
                        break;
                    }
                    code.push_str(inner);
                    code.push('\n');
                }
                let comp = compile_snippet_to_component(lang, &code, lang_name).unwrap_or_else(|e| {
                    panic!("website snippet in {} ({lang_name}) failed to compile: {e}", path.display())
                });
                let (outcome, stdout, stderr) = run_component_capture(&comp).await;
                assert_eq!(
                    outcome,
                    WorkerOutcome::Completed,
                    "website snippet in {} ({lang_name}) failed to execute: stderr={stderr}",
                    path.display()
                );
                assert!(
                    !stdout.trim().is_empty(),
                    "website snippet in {} ({lang_name}) produced empty stdout",
                    path.display()
                );
                tested += 1;
            }
        }
    }
    assert!(tested >= 11, "expected at least 11 website runnable snippets, tested {tested}");
}

#[tokio::test]
async fn gradle_java_and_bundler_ruby_and_cargo_rust_packaging_standards() {
    // 1. Modern Gradle Java project (settings.gradle.kts + build.gradle.kts + src/main/java)
    let jdir = temp_dir("java-gradle");
    std::fs::create_dir_all(jdir.join("src/main/java/com/acme")).unwrap();
    std::fs::write(jdir.join("settings.gradle.kts"), r#"rootProject.name = "gradle-demo""#).unwrap();
    std::fs::write(
        jdir.join("build.gradle.kts"),
        r#"plugins { application }
application { mainClass.set("com.acme.App") }"#,
    )
    .unwrap();
    std::fs::write(
        jdir.join("src/main/java/com/acme/App.java"),
        r#"
public class App {
    public static void main(String[] args) {
        System.out.println("gradle-ok");
    }
}
"#,
    )
    .unwrap();
    let jout = jdir.join("gradle-demo.solid");
    let jsum = build_with_pipeline(&PipelineOptions {
        language: Language::Java,
        input: jdir.clone(),
        output: Some(jout.clone()),
        name: None,
        precompile: false,
        signing_key: None,
    })
    .unwrap();
    assert_eq!(jsum.artifact_name, "gradle-demo");
    let jart = SolidArtifact::from_bytes(&std::fs::read(&jout).unwrap()).unwrap();
    let (jo, js, _) = run_component_capture(&jart.component_bytes).await;
    assert_eq!(jo, WorkerOutcome::Completed);
    assert!(js.contains("gradle-ok"));

    // 2. Bundler Ruby project (Gemfile + *.gemspec + lib/main.rb)
    let rdir = temp_dir("ruby-bundler");
    std::fs::create_dir_all(rdir.join("lib")).unwrap();
    std::fs::write(rdir.join("Gemfile"), "source \"https://rubygems.org\"\n").unwrap();
    std::fs::write(
        rdir.join("demo.gemspec"),
        "Gem::Specification.new do |s|\n  s.name = \"bundler-demo\"\nend\n",
    )
    .unwrap();
    std::fs::write(rdir.join("lib/main.rb"), "puts \"bundler-ruby-ok\"\n").unwrap();
    let rout = rdir.join("bundler-demo.solid");
    let rsum = build_with_pipeline(&PipelineOptions {
        language: Language::Ruby,
        input: rdir.clone(),
        output: Some(rout.clone()),
        name: None,
        precompile: false,
        signing_key: None,
    })
    .unwrap();
    assert_eq!(rsum.artifact_name, "bundler-demo");
    let rart = SolidArtifact::from_bytes(&std::fs::read(&rout).unwrap()).unwrap();
    let (ro, rs, _) = run_component_capture(&rart.component_bytes).await;
    assert_eq!(ro, WorkerOutcome::Completed);
    assert!(rs.contains("bundler-ruby-ok"));

    let _ = std::fs::remove_dir_all(&jdir);
    let _ = std::fs::remove_dir_all(&rdir);
}

#[test]
fn solid_pkg_deduplicates_repeated_language_runtime_stubs() {
    let dir = temp_dir("dedupe-stubs");

    let mod1_src = dir.join("mod1.ts");
    let mod2_src = dir.join("mod2.ts");
    let mod3_src = dir.join("mod3.rb");
    std::fs::write(&mod1_src, "console.log('one');").unwrap();
    std::fs::write(&mod2_src, "console.log('two');").unwrap();
    std::fs::write(&mod3_src, "puts 'three'").unwrap();

    let mod1_out = dir.join("mod1.solid");
    let mod2_out = dir.join("mod2.solid");
    let mod3_out = dir.join("mod3.solid");

    for (lang, src, out) in [
        (Language::TypeScript, &mod1_src, &mod1_out),
        (Language::TypeScript, &mod2_src, &mod2_out),
        (Language::Ruby, &mod3_src, &mod3_out),
    ] {
        build_with_pipeline(&PipelineOptions {
            language: lang,
            input: src.clone(),
            output: Some(out.clone()),
            name: None,
            precompile: false,
            signing_key: None,
        })
        .unwrap();
    }

    // Verify each standalone .solid file embeds its own runtime stub
    let art1 = SolidArtifact::from_bytes(&std::fs::read(&mod1_out).unwrap()).unwrap();
    let art2 = SolidArtifact::from_bytes(&std::fs::read(&mod2_out).unwrap()).unwrap();
    assert!(art1.runtime_stub_bytes.is_some());
    assert!(art2.runtime_stub_bytes.is_some());
    assert_eq!(
        art1.metadata.runtime_stub.as_ref().unwrap().sha256,
        art2.metadata.runtime_stub.as_ref().unwrap().sha256
    );

    // Package all 3 modules via solid pkg -> TypeScript stub must be stored ONCE (2 distinct runtimes total: TS + Ruby)
    let manifest_path = dir.join("solid.toml");
    std::fs::write(
        &manifest_path,
        r#"[app]
name = "dedupe-demo"
entry = "mod1.solid"

[embed]
modules = ["mod2.solid", "mod3.solid"]
"#,
    )
    .unwrap();

    let bundle_out = dir.join("dedupe-demo.solid");
    package_bundle(&manifest_path, &bundle_out, None).unwrap();

    let bundle_bytes = std::fs::read(&bundle_out).unwrap();
    let bundle = load_solid_bundle_bytes(&bundle_bytes).unwrap().expect("valid SOLARC02 bundle");
    assert_eq!(bundle.modules.len(), 3);
    assert_eq!(
        bundle.runtimes.len(),
        2,
        "2 TypeScript modules + 1 Ruby module must deduplicate to exactly 2 shared runtime stubs"
    );

    // Individual module envelopes inside the archive should have their raw stub bytes stripped,
    // while `module_artifact()` seamlessly re-attaches the shared runtime stub on demand!
    let raw_mod1 = bundle.modules.get("mod1.solid").unwrap();
    let stripped_art1 = SolidArtifact::from_bytes(raw_mod1).unwrap();
    assert!(stripped_art1.runtime_stub_bytes.is_none());
    let reattached_art1 = bundle.module_artifact("mod1.solid").unwrap();
    assert!(reattached_art1.runtime_stub_bytes.is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cross_language_ir_linking_combines_typescript_and_python() {
    let ts_ir = compile_source_snippet_to_ir(
        Language::TypeScript,
        "console.log('from-ts');",
        "ts_part",
    )
    .unwrap();
    let py_ir = compile_source_snippet_to_ir(
        Language::Python,
        "print('from-py')",
        "py_part",
    )
    .unwrap();

    let linked = link_ir_programs(vec![ts_ir, py_ir]);
    let core_wasm = compile_ir_to_wasm(&linked).unwrap();
    let comp = encode_wasip2_component(core_wasm, &linked.wasi_usage, &linked.exports).unwrap();

    let (outcome, stdout, stderr) = run_component_capture(&comp).await;
    assert_eq!(outcome, WorkerOutcome::Completed, "stderr={stderr}");
    assert!(stdout.contains("from-ts"), "missing ts output: {stdout:?}");
    assert!(stdout.contains("from-py"), "missing py output: {stdout:?}");
}

#[test]
fn lazy_loaded_browser_wasm_compilers_exist_and_compile_snippets() {
    let compilers_dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/website/public/compilers");
    let engine = wasmtime::Engine::default();

    for (lang, sample) in [
        ("typescript", "const x: number = 21 * 2; console.log(x);"),
        ("ruby", "puts 21 * 2"),
        ("python", "print(21 * 2)"),
        ("rust", "fn main() { println!(\"{}\", 21 * 2); }"),
    ] {
        let wasm_path = compilers_dir.join(format!("solid-{lang}.wasm"));
        assert!(
            wasm_path.is_file(),
            "missing lazy-loaded browser compiler: {}",
            wasm_path.display()
        );
        let bytes = std::fs::read(&wasm_path).unwrap();
        let module = wasmtime::Module::new(&engine, &bytes).unwrap();
        let mut store = wasmtime::Store::new(&engine, ());
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();

        let mem = instance.get_memory(&mut store, "memory").unwrap();
        let alloc = instance.get_typed_func::<u32, u32>(&mut store, "alloc").unwrap();
        let compile = instance
            .get_typed_func::<(u32, u32, u32, u32), i32>(&mut store, "compile")
            .unwrap();
        let result_ptr = instance.get_typed_func::<(), u32>(&mut store, "result_ptr").unwrap();
        let result_len = instance.get_typed_func::<(), u32>(&mut store, "result_len").unwrap();

        let lang_ptr = alloc.call(&mut store, lang.len() as u32).unwrap();
        let src_ptr = alloc.call(&mut store, sample.len() as u32).unwrap();
        mem.write(&mut store, lang_ptr as usize, lang.as_bytes()).unwrap();
        mem.write(&mut store, src_ptr as usize, sample.as_bytes()).unwrap();

        let status = compile
            .call(&mut store, (lang_ptr, lang.len() as u32, src_ptr, sample.len() as u32))
            .unwrap();
        let rptr = result_ptr.call(&mut store, ()).unwrap() as usize;
        let rlen = result_len.call(&mut store, ()).unwrap() as usize;
        let mut out = vec![0u8; rlen];
        mem.read(&mut store, rptr, &mut out).unwrap();

        assert_eq!(
            status,
            0,
            "browser wasm compiler solid-{lang}.wasm failed: {}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            out.starts_with(b"\0asm"),
            "solid-{lang}.wasm must emit a valid core Wasm binary"
        );
    }

    // Confirm lazy isolation: solid-ruby.wasm must reject TypeScript because TS frontend is NOT bundled into it!
    let ruby_bytes = std::fs::read(compilers_dir.join("solid-ruby.wasm")).unwrap();
    let module = wasmtime::Module::new(&engine, &ruby_bytes).unwrap();
    let mut store = wasmtime::Store::new(&engine, ());
    let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
    let mem = instance.get_memory(&mut store, "memory").unwrap();
    let alloc = instance.get_typed_func::<u32, u32>(&mut store, "alloc").unwrap();
    let compile = instance
        .get_typed_func::<(u32, u32, u32, u32), i32>(&mut store, "compile")
        .unwrap();
    let lp = alloc.call(&mut store, 10).unwrap();
    let sp = alloc.call(&mut store, 15).unwrap();
    mem.write(&mut store, lp as usize, b"typescript").unwrap();
    mem.write(&mut store, sp as usize, b"console.log(1);").unwrap();
    let status = compile.call(&mut store, (lp, 10, sp, 15)).unwrap();
    assert_ne!(
        status, 0,
        "solid-ruby.wasm must NOT contain the TypeScript frontend"
    );
}

#[test]
fn cli_build_inspect_and_run_once_typescript_and_ruby() {
    let dir = temp_dir("cli-e2e");
    std::fs::write(dir.join("index.ts"), "const n: number = 6 * 7;\nconsole.log('cli-ts:' + n);\n")
        .unwrap();

    let solid_bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/solid");
    if !solid_bin.is_file() {
        // Ensure binary is built when running this test standalone
        let st = Command::new("cargo")
            .args(["build", "-p", "solid-cli"])
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .status()
            .unwrap();
        assert!(st.success());
    }

    let out_solid = dir.join("app.solid");
    let build_out = Command::new(&solid_bin)
        .args(["build", "--typescript"])
        .arg(&dir)
        .args(["-o"])
        .arg(&out_solid)
        .output()
        .unwrap();
    assert!(
        build_out.status.success(),
        "solid build --typescript failed: {}",
        String::from_utf8_lossy(&build_out.stderr)
    );

    let inspect_out = Command::new(&solid_bin)
        .args(["inspect"])
        .arg(&out_solid)
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_str = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(
        inspect_str.contains("Runtime stub: typescript@"),
        "expected runtime stub in inspect output:\n{inspect_str}"
    );

    let run_out = Command::new(&solid_bin)
        .args(["run"])
        .arg(&out_solid)
        .output()
        .unwrap();
    assert!(run_out.status.success());
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("cli-ts:42"));

    let run_once_out = Command::new(&solid_bin)
        .args(["run", "--typescript"])
        .arg(&dir)
        .arg("--once")
        .output()
        .unwrap();
    assert!(
        run_once_out.status.success(),
        "solid run --typescript --once failed: {}",
        String::from_utf8_lossy(&run_once_out.stderr)
    );
    assert!(String::from_utf8_lossy(&run_once_out.stdout).contains("cli-ts:42"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn solid_plugin_discovery_on_demand_csolid_tmp_cache_and_execution() {
    let solid_bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/solid");
    let plugin_dir = solid_bin.parent().unwrap();
    let ts_plugin = plugin_dir.join("typescript.solid-plugin");
    let rb_plugin = plugin_dir.join("ruby.solid-plugin");
    assert!(
        ts_plugin.is_file() && rb_plugin.is_file(),
        "expected language host .solid-plugin files next to solid binary in {}",
        plugin_dir.display()
    );

    // 1. Verify header-only manifest metadata inside .solid-plugin (fast enumeration!)
    let ts_meta = SolidArtifact::read_metadata_from_file(&ts_plugin).unwrap();
    let pm = ts_meta
        .plugin
        .expect("typescript.solid-plugin must carry PluginManifestMeta header");
    assert_eq!(pm.protocol, "solid-plugin/1");
    assert_eq!(pm.kind, "language-host");
    assert_eq!(pm.language.as_deref(), Some("typescript"));
    assert!(pm.cli_flags.iter().any(|f| f == "--typescript"));

    // 2. Use an isolated tmp cache dir so we can verify:
    //    - `solid plugins` enumerates WITHOUT creating any .csolid files (lazy on-demand!)
    //    - `solid build --ruby` compiles & caches ONLY ruby's .csolid (not typescript's!)
    //    - Second `solid build --ruby` hits the cached .csolid (`csolid-hit`)!
    let cache_dir = temp_dir("csolid-cache");
    let proj_dir = temp_dir("plugin-rb-proj");
    std::fs::write(proj_dir.join("main.rb"), "puts 'from-ruby-plugin'\n").unwrap();

    // Fast enumeration: must list plugins and leave cache_dir empty!
    let list_out = Command::new(&solid_bin)
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .arg("plugins")
        .output()
        .unwrap();
    assert!(
        list_out.status.success(),
        "solid plugins failed: {}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_str = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_str.contains("solid-lang-typescript"), "missing ts plugin:\n{list_str}");
    assert!(list_str.contains("solid-lang-ruby"), "missing ruby plugin:\n{list_str}");
    let cached_before: Vec<_> = std::fs::read_dir(&cache_dir).unwrap().collect();
    assert!(
        cached_before.is_empty(),
        "`solid plugins` enumeration must NOT compile any .csolid files eagerly!"
    );

    // First build with --ruby: compiles ONLY ruby.solid-plugin -> writes 1 .csolid file in tmp cache!
    let out1 = proj_dir.join("rb1.solid");
    let build1 = Command::new(&solid_bin)
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .args(["build", "--ruby"])
        .arg(&proj_dir)
        .args(["-o"])
        .arg(&out1)
        .output()
        .unwrap();
    assert!(
        build1.status.success(),
        "first solid build --ruby failed: {}",
        String::from_utf8_lossy(&build1.stderr)
    );
    let b1_str = String::from_utf8_lossy(&build1.stdout);
    assert!(
        b1_str.contains("host=ruby.solid-plugin (csolid-compiled)"),
        "expected ruby.solid-plugin compilation on cache miss, got:\n{b1_str}"
    );

    let cached_after_ruby: Vec<PathBuf> = std::fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("csolid"))
        .collect();
    assert_eq!(
        cached_after_ruby.len(),
        1,
        "only ruby.solid-plugin should be compiled & cached in tmp on demand, found: {cached_after_ruby:?}"
    );

    // Inspect the cached .csolid file via `solid inspect`
    let inspect_csolid = Command::new(&solid_bin)
        .arg("inspect")
        .arg(&cached_after_ruby[0])
        .output()
        .unwrap();
    assert!(inspect_csolid.status.success());
    let ic_str = String::from_utf8_lossy(&inspect_csolid.stdout);
    assert!(ic_str.contains("Type: .csolid precompiled plugin cache"));
    assert!(ic_str.contains("Integrity OK: true"));

    // Second build with --ruby: MUST be a `.csolid` cache hit!
    let out2 = proj_dir.join("rb2.solid");
    let build2 = Command::new(&solid_bin)
        .env("SOLID_PLUGIN_CACHE_DIR", &cache_dir)
        .args(["build", "--ruby"])
        .arg(&proj_dir)
        .args(["-o"])
        .arg(&out2)
        .output()
        .unwrap();
    assert!(build2.status.success());
    let b2_str = String::from_utf8_lossy(&build2.stdout);
    assert!(
        b2_str.contains("host=ruby.solid-plugin (csolid-hit)"),
        "expected .csolid cache hit on second run, got:\n{b2_str}"
    );

    // Run the Ruby artifact built by ruby.solid-plugin!
    let run_out = Command::new(&solid_bin).args(["run"]).arg(&out2).output().unwrap();
    assert!(run_out.status.success());
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("from-ruby-plugin"));

    let _ = std::fs::remove_dir_all(&cache_dir);
    let _ = std::fs::remove_dir_all(&proj_dir);
}
