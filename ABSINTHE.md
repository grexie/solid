# Absinthe — Open Pixels, Zero Cloud

**Absinthe** is the fruity-flavoured, locally executed image generation family in the Grexie / Solid AI lineup, sharing **The Cellar** (`~/.solid/cellar`), `solid-pinot-core` quantization/tensor primitives, `solid:gpu/compute@0.1.0` (`wgpu` Metal/Vulkan/DX12 + WebGPU), and Solid's capability-controlled execution model alongside **Pinot** and **Pinot Firewater**.

## The Grexie AI Family

| Product | Intelligence | Interface | Unified Registry |
|---|---|---|---|
| **Pinot** | Language generation | Text → Text | The Cellar (`~/.solid/cellar`) |
| **Pinot Firewater** | Discriminative decisions | JSON → Scores | The Cellar (`~/.solid/cellar`) |
| **Absinthe** | Image generation | Text → Image | The Cellar (`~/.solid/cellar`) |

## Four Fruity Flavours (Target Tiers)

| Flavour | Target Params | Approx. 4-bit Bottle\* | Target Resolution / Steps\*\* | Intended Role |
|---|---:|---:|---|---|
| **Absinthe Yuzu** | 150M | ~85 MB | 256–512px · 4 steps | Icons, sprites, live browser canvas (`Wasm` / WebGPU) |
| **Absinthe Peach** | 500M | ~280 MB | 512–768px · 4–6 steps | Illustrations, UI assets, Grexie Pages local image copilot |
| **Absinthe Plum** | 1.5B | ~850 MB | 768–1024px · 8–12 steps | Everyday creative generation & prompt adherence |
| **Absinthe Blackberry** | 4B | ~2.5 GB | 1024–1536px · 16–20 steps | Flagship photorealism & studio lighting on native GPU |

*\*Hybrid quantization: 4-bit `Q4_0` DiT transformer weights with `F32` norms and VAE decoder weights preserved to prevent pixel banding/artifacts.*
*\*\*Step counts and resolutions are research targets until demonstrated on converted open-weight checkpoints.*

Specialties: `-photo`, `-vector`, `-pixel` (e.g. `peach-vector:2026-q4`).

## Staged Open-Weight Development Plan

Following strict numerical-parity engineering (converting a proven open-weight model before committing to a custom architecture, keeping each model's native pretrained text encoder rather than assuming cross-model compatibility):

1. **Select compact permissive open-weight base:** e.g. Apache-2.0 **SANA-Sprint-0.6B** (~590M Linear DiT + 32× DC-AE, 1–4 consistency steps) for **Absinthe Peach**, and **SANA-Sprint-1.6B** for **Absinthe Plum** (with transparent attribution to upstream licenses/text-encoder terms).
2. **Establish reference image quality & latency benchmarks:** FID / CLIPScore / GenEval & ms-per-image on reference PyTorch/Diffusers.
3. **Convert exact weights into `ABSN01` bottle format:** SHA-256-verified 16-byte-aligned binary envelope loadable directly by `solid-absinthe`.
4. **Verify native Solid numerical parity:** Confirm latent & pixel equivalence between PyTorch reference and pure-Rust `solid-absinthe`.
5. **Apply hybrid `Q4_0` + `wgpu`/WebGPU WGSL acceleration:** Benchmark speed & FID/CLIPScore delta across CPU, Apple Metal, Vulkan/DX12, and browser WebGPU.
6. **Investigate progressive distillation** into sub-200M **Absinthe Yuzu** for instant browser Grexie Pages asset generation.

## Solid CLI, WIT & Browser Integration

- **WIT Interface:** `wit/absinthe.wit` (`solid:absinthe/generation@0.1.0`)
- **Native Plugin:** `libsolid_absinthe.dylib/.so/.dll` (fuel-metered per ODE step)
- **Browser Wasm:** `absinthe_*` exports inside `examples/website/public/pinot/pinot.wasm` (zero Python/PyTorch at deployment)
- **CLI:**
  ```bash
  solid absinthe list
  solid absinthe pull peach --proto
  solid absinthe draw peach "a snowy cabin at twilight" -o cabin.png --steps 4
  solid absinthe serve peach --bind 127.0.0.1:8081   # OpenAI-compatible POST /v1/images/generations
  ```
