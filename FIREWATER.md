# Pinot Firewater — Architecture & API Specification

**Pinot Firewater** is an open-weight, non-autoregressive, single-forward-pass transformer decision model for the Solid ecosystem. It accepts arbitrary JSON context (`state` / `context`) plus natural-language propositions (`questions`) and returns calibrated numerical probability scores directly from a discriminative scoring head — with **zero autoregressive token generation** (`output_tokens == 0`).

> **Note on TypeSafe Jev comparison:** Firewater's API and typed System-1 decision primitives (`noul`, `choice`, `score`) are inspired by publicly documented TypeSafe Jev behaviour (`POST /v1/systemone`). Because Jev's internal weights and architecture are proprietary, Firewater makes **no claim of internal architectural equivalence** to Jev — Firewater specifies its own open, auditable Bidirectional Encoder + Question-Conditioned Cross-Attention architecture below.

---

## 1. Supported Request & Response Schemas

Firewater supports both **flat shorthand JSON** (`POST /v1/score`, `solid pinot run firewater < input.json`) and **TypeSafe Jev-style System One JSON** (`POST /v1/systemone`, also auto-detected on `POST /v1/score`). All caller JSON keys are preserved verbatim by the host.

### 1.1 Flat Shorthand (`POST /v1/score`)

**Input:**
```json
{
  "context": {
    "message": "I would like a refund for my order.",
    "customer": {
      "account_age_days": 365,
      "previous_refunds": 0
    }
  },
  "questions": {
    "refund_request": "Is the customer requesting a refund?",
    "fraudulent": "Does the request appear fraudulent?",
    "urgent": "Does the request require urgent attention?"
  }
}
```

**Output:**
```json
{
  "refund_request": 0.998,
  "fraudulent": 0.021,
  "urgent": 0.143
}
```

### 1.2 Jev-Style System One (`POST /v1/systemone` or typed `questions`)

Supports all three structured text decision primitives in parallel against one shared context encoding:
- **`noul`** — Independent binary proposition → calibrated sigmoid probability in `(0.0, 1.0)`.
- **`choice`** — Mutually exclusive classification over `2..=255` labeled criteria → softmax distribution summing to `1.0`, selected key, and normalized entropy confidence $1 - H(p)/\ln K$.
- **`score`** — Ordered ordinal rubric over `2..=10` levels → softmax level probabilities, continuous probability-weighted expected score $\sum_{k=0}^{L-1} k \cdot p_k$, legend, and confidence.

**Input:**
```json
{
  "model": "firewater-500m",
  "state": {
    "message": "Stripe checkout has returned HTTP 500 for 3 days and we are losing sales!"
  },
  "questions": {
    "is_urgent": {
      "type": "noul",
      "instructions": "Conveys acute time-sensitivity or revenue loss."
    },
    "department": {
      "type": "choice",
      "instructions": "Which team should handle this?",
      "criteria": {
        "billing": "Invoices or subscription charges.",
        "technical": "API errors, HTTP 500, or integration bugs.",
        "sales": "Enterprise upgrades or new contracts."
      }
    },
    "frustration": {
      "type": "score",
      "instructions": "Rate customer frustration intensity.",
      "criteria": [
        "Calm and polite inquiry.",
        "Mild friction or inconvenience.",
        "High frustration, anger, or churn threat."
      ]
    }
  }
}
```

**Output (`output_tokens: 0`):**
```json
{
  "model": "firewater-500m:2026-q4",
  "answers": {
    "is_urgent": { "type": "noul", "noul": 0.994 },
    "department": {
      "type": "choice",
      "choice": "technical",
      "confidence": 0.96,
      "probabilities": { "billing": 0.01, "technical": 0.98, "sales": 0.01 }
    },
    "frustration": {
      "type": "score",
      "score": 1.95,
      "confidence": 0.89,
      "legend": { "0": "Calm...", "1": "Mild...", "2": "High..." },
      "probabilities": { "0": 0.0, "1": 0.05, "2": 0.95 }
    }
  },
  "usage": {
    "input_tokens": 118,
    "output_tokens": 0,
    "propositions_scored": 7
  }
}
```

---

## 2. Non-Autoregressive Architecture (`FIRE01`)

Firewater avoids causal token decoding completely and instead separates **shared state encoding** from **parallel question-conditioned scoring**:

1. **Key-Order-Invariant & Injection-Resistant JSON Canonicalizer (`canonicalize_json_state`)**
   - Recursively sorts all JSON object keys lexicographically before tokenization so permuting JSON keys produces **bit-for-bit identical scores** (`max_delta == 0.0`).
   - Escapes structural delimiters (`<|...|>`) inside untrusted strings so embedded prompt-injection payloads cannot spoof encoder framing.

2. **Stage 1 — Shared Bidirectional Context Encoder (runs ONCE per request)**
   - Lossless byte-level BPE tokenizer (`solid-pinot`, zero `<unk>`).
   - `N_enc` Pre-Norm Bidirectional Transformer Encoder layers: `RMSNorm` → full bidirectional Multi-Head / Grouped-Query Attention with `RoPE` (**no causal mask**) → `SwiGLU` FFN.
   - Pre-projects shared cross-attention Key/Value tensors $(K_l, V_l)$ once across all cross-attention layers for reuse by every question in the batch.

3. **Stage 2 — Question-Conditioned Cross-Attention (parallel & order-invariant)**
   - Each proposition (`noul` statement, `choice` criterion, or `score` rubric level) is embedded and pooled independently into a query vector $z \in \mathbb{R}^d$.
   - `N_cross` cross-attention layers refine $z$ directly against the pre-projected shared $(K_l, V_l)$ context + `SwiGLU` FFN.
   - Because propositions never attend to each other, **question ordering has zero effect on output probabilities** (`max_delta == 0.0`).

4. **Stage 3 — Calibrated Scalar Discriminative Scoring Head**
   - A shared `F32` projection head computes $\ell_i = (w^\top \text{RMSNorm}(z_i) + b) / \tau$, where $\tau > 0$ is a post-hoc temperature calibration scalar stored in the `FIRE01` header.
   - Applies `sigmoid` (`noul`) or `softmax` (`choice`, `score`). No fixed task label vocabulary — arbitrary unseen questions and JSON schemas are evaluated zero-shot.

5. **4-Bit `Q4_0` Bottle Format (`FIRE01\0\0`)**
   - 2D weight matrices are quantized into 20-byte symmetric `Q4_0` blocks (32 weights: 4B `f32` scale + 16B packed nibbles), matching `solid-pinot` and `solid:gpu/compute@0.1.0`'s `WGSL_MATVEC_Q4_0` compute shader.
   - 1D RMSNorm vectors and the scalar discriminative scoring head remain in `F32` to preserve probability calibration.
   - Protected by a trailing 32-byte SHA-256 integrity digest verified prior to loading.

---

## 3. Provisional Model Sizes

| Variant | Slug | Parameters | Approx. Q4 Weights\* | Browser / Native Target |
| :--- | :--- | ---: | ---: | :--- |
| **Firewater 100M** | `firewater-100m` | 100M | ~50 MB | Browser Wasm / WebGPU & edge workers |
| **Firewater 500M** | `firewater-500m` (`firewater`) | 500M | ~250 MB | Browser WebGPU & everyday local routing |
| **Firewater 1.5B** | `firewater-1.5b` | 1.5B | ~750 MB | High-accuracy workstation & server |

\*Provisional targets excluding KV/activation buffers. Final dimensions will be selected from empirical accuracy, AUROC, Brier, ECE, latency, and peak-memory benchmarks.

---

## 4. Solid Integration Surfaces

- **Standalone Native DLL Plugin (`crates/solid-firewater` → `libsolid_firewater.{dylib,so,dll}`):**
  Implements [wit/firewater.wit](wit/firewater.wit) (`solid:pinot/firewater@0.1.0`) via `solid-native-abi` with `FirewaterPolicy`, SHA-256 `NativeAssetRegistry` zero-copy loading, and host fuel metering. Available to all 22 Solid language frontends with zero Python or PyTorch at deployment.
- **Native CLI (`solid pinot`):**
  - `solid pinot pull firewater --proto`
  - `solid pinot run firewater < input.json`
  - `solid pinot serve firewater --bind 127.0.0.1:8080` (`POST /v1/score`, `POST /v1/systemone`, `GET /v1/models`, `GET /health`)
  - `solid pinot quantize input.firewater -o output.firewater --bits 4`
  - `solid pinot eval firewater [--dataset eval.json]`
- **Browser Runtime (`crates/solid-pinot-wasm` → `pinot.wasm` + `pinot-browser.mjs`):**
  Compiles the exact same Rust `FirewaterModel` to zero-import `wasm32-unknown-unknown`, with Browser Cache API bottle storage and `navigator.gpu` WebGPU `WGSL_MATVEC_Q4_0` shader dispatch.

---

## 5. Offline Training & Calibration Pipeline

See [training/firewater/train_firewater.py](training/firewater/train_firewater.py) for the reproducible offline training recipe:
- Multi-domain discriminative training over arbitrary JSON contexts + propositions (intent, moderation, NLI, fraud, routing, numerical/financial reasoning, tool selection, contradictory/insufficient evidence, hard negatives, and adversarial inputs).
- Deterministic SHA-256 schema/example hashing to prevent train/validation/test leakage.
- Discriminative losses: binary cross-entropy (`noul`), multi-class cross-entropy (`choice`), and cross-entropy + Earth Mover's Distance (`score`).
- Post-hoc validation temperature scaling ($\tau$) evaluated independently with AUROC, Brier score, and 10-bin Expected Calibration Error (ECE).
- Exports verified `FIRE01` bottles (`F32` and `Q4_0`) directly consumable by `solid-firewater`, `solid-cli`, and browser `pinot.wasm`.
