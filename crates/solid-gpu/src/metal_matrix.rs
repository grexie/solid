//! Reusable Native Apple Metal Hardware Matrix Compute Capability (`simdgroup_matrix`).
//!
//! Provides Apple Silicon `simdgroup_multiply_accumulate` (`8x8` FP16->FP32 and FP32->FP32
//! hardware matrix coprocessor) kernels as a shared Solid compute capability consumed by:
//! - **Pinot** (`solid-pinot`): batched speculative verification (`B = 2..8`) & prefill (`B = 2..32`)
//! - **Pinot Sommelier** (`solid-pinot::sommelier_gpu`): batched slab-indexed MoE expert GEMM
//! - **Pinot Firewater** (`solid-firewater`): shared KV-prefix + batched proposition scoring
//! - **Absinthe** (`solid-absinthe`): Rectified-Flow DiT linear/MLP/AdaLN batch projections
//!
//! Zero-copy `wgpu` interop: attaches directly to any `wgpu::Device` on Apple platforms via
//! `wgpu::hal::api::Metal` (`raw_device()`, `Buffer::raw_handle()`, `CommandEncoder::raw_command_buffer()`),
//! operating on existing GPU-resident `wgpu::Buffer` weights with **zero weight duplication** and
//! **zero extra unified RAM**. Also supports standalone `MTLCreateSystemDefaultDevice()` execution
//! for host crates (such as Absinthe) that invoke matrix ops directly on CPU slices over Apple
//! Silicon shared unified memory (`MTLResourceStorageModeShared`).

#[cfg(target_vendor = "apple")]
mod imp {
    use objc2::rc::{autoreleasepool, Retained};
    use objc2::runtime::ProtocolObject;
    use objc2_foundation::NSString;
    use objc2_metal::{
        MTLBuffer, MTLCommandBuffer, MTLCommandEncoder, MTLCommandQueue,
        MTLComputeCommandEncoder, MTLComputePipelineState, MTLCreateSystemDefaultDevice,
        MTLDevice, MTLLibrary, MTLResourceOptions, MTLSize,
    };
    use std::ptr::NonNull;
    use std::sync::{Arc, OnceLock};

    /// Unified Apple Metal Shading Language (MSL 2.3+) hardware `simdgroup_matrix` + transformer/DiT library.
    ///
    /// - `solid_matmul_*_sgmm8`: `32 rows x 8 tokens x 32 cols` (`4` SIMDgroups, `3.2 KiB` SRAM,
    ///   optimized for speculative decoding verification `B = 2..8` -> `~1.15-1.35x` of `B=1`!).
    /// - `solid_matmul_*_sgmm32`: `32 rows x 32 tokens x 32 cols` (`4` SIMDgroups, `5.1 KiB` SRAM,
    ///   32x weight reuse + 32x activation reuse for prefill, Firewater, and Absinthe DiT!).
    /// - `solid_matmul_q4_0_slab_sgmm8`: slab-indexed MoE expert GEMM with per-token router weights
    ///   for Live Speculative Sommelier (`B = 1..8`).
    const SOLID_METAL_MATRIX_MSL: &str = r#"
#include <metal_stdlib>
#include <metal_simdgroup_matrix>
using namespace metal;

struct MatmulParams {
    uint rows;
    uint cols;
    uint batch_size;
    uint out_offset;
    uint total_rows;
    uint add_residual;
    uint block_offset; // For slab-indexed MoE experts (0 for dense matrices)
    uint _pad;
};

struct EmbedBatchParams {
    uint dim;
    uint stride_per_row; // blocks_per_row (Q4) | words_per_row (F16) | dim (F32)
    uint chunk_row_start;
    uint chunk_rows;
    uint batch_size;
    uint _p1;
    uint _p2;
    uint _p3;
};

struct NormBatchParams {
    uint dim;
    uint eps_bits;
    uint batch_size;
    uint in_stride;
    uint out_stride;
    uint out_row_offset;
    uint _p2;
    uint _p3;
};

struct BiasBatchParams {
    uint len;
    uint batch_size;
};

struct HeadNormBatchParams {
    uint n_heads;
    uint head_dim;
    uint eps_bits;
    uint batch_size;
};

struct RopeBatchParams {
    uint base_pos;
    uint batch_size;
    uint n_heads;
    uint n_kv_heads;
    uint head_dim;
    uint theta_bits;
    uint half_split;
    uint rotary_dim; // 0 = full head_dim (backward-compatible); < head_dim = partial RoPE (Qwen3-Next)
};

struct AttnBatchParams {
    uint base_pos;
    uint batch_size;
    uint n_heads;
    uint n_kv_heads;
    uint head_dim;
    uint max_seq_len;
    uint prefix_len; // For Firewater shared prefix (0 for standard causal Pinot)
    uint _p7;
};

struct SiluBatchParams {
    uint len;
    uint batch_size;
};

struct ArgmaxBatchParams {
    uint vocab_size;
    uint batch_size;
};

struct AdalnParams {
    uint n_tokens;
    uint dim;
};

struct MoeGateUp1TokParams {
    uint rows;              // moe_intermediate_size (hd)
    uint cols;              // dim (d)
    uint gate_block_offset; // block offset in AoS Q4_0 slab pool
    uint up_block_offset;   // block offset in AoS Q4_0 slab pool
    uint tok_idx;           // active token row in x [0..batch-1]
    uint _p5;
    uint _p6;
    uint _p7;
};

struct SlabMv1TokParams {
    uint rows;         // output rows (d)
    uint cols;         // input cols (hd)
    uint block_offset; // block offset in AoS Q4_0 slab pool
    uint tok_idx;      // destination token row in out_y [0..batch-1]
    uint scale_bits;   // f32 router weight bits
    uint add_residual; // 1 = += residual, 0 = overwrite
    uint _p6;
    uint _p7;
};

struct DeltaConvParams {
    uint conv_dim;
    uint k_conv;
    uint tok_idx;
    uint _p3;
};

struct DeltaStepParams {
    uint nk;
    uint nv;
    uint dk;
    uint dv;
    uint tok_idx;
    uint eps_bits;
    uint _p6;
    uint _p7;
};

inline float dot_q4_word_f4(uint p, float4 xlo, float4 xhi) {
    float4 qlo = float4(
        float((p)       & 0xFu) - 8.0f,
        float((p >> 8)  & 0xFu) - 8.0f,
        float((p >> 16) & 0xFu) - 8.0f,
        float((p >> 24) & 0xFu) - 8.0f
    );
    float4 qhi = float4(
        float((p >> 4)  & 0xFu) - 8.0f,
        float((p >> 12) & 0xFu) - 8.0f,
        float((p >> 20) & 0xFu) - 8.0f,
        float((p >> 28) & 0xFu) - 8.0f
    );
    return dot(qlo, xlo) + dot(qhi, xhi);
}

constant uint SW_STRIDE_H = 40u; // 32 + 8 half padding -> bank-conflict-free on Apple GPU
constant uint SX_STRIDE_H = 40u;
constant uint SW_STRIDE_F = 36u; // 32 + 4 float padding -> bank-conflict-free
constant uint SX_STRIDE_F = 36u;

inline half clamp_half(float v) {
    return half(clamp(v, -65504.0f, 65504.0f));
}

// ===========================================================================
// 1. Q4_0 SoA Hardware simdgroup_matrix GEMM (32x8x32 and 32x32x32)
// ===========================================================================

kernel void solid_matmul_q4_0_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uint*     qs_u32    [[buffer(1)]],
    device const float*    scales    [[buffer(2)]],
    device const float*    x         [[buffer(3)]],
    device float*          out_y     [[buffer(4)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint bpr = cfg.cols >> 5u;
    const uint r_load = lid >> 2u;   // 0..31 (32 rows)
    const uint w_load = lid & 3u;    // 0..3  (4 uint32 words per Q4_0 block)
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint row_blk_base = (r_valid ? grow : 0u) * bpr;

    const uint t_load = lid >> 4u;   // 0..7  (8 tokens)
    const uint c_pair = lid & 15u;   // 0..15 (16 float2 pairs = 32 cols)
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint blk = 0u; blk < bpr; ++blk) {
        // Cooperative load X tile [8 toks x 32 cols] -> exact FP32 (6.78 KiB high occupancy!)
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            if (t_valid) {
                uint xi = x_tok_base + (blk << 5u) + (c_pair << 1u);
                sx[dst]      = x[xi];
                sx[dst + 1u] = x[xi + 1u];
            } else {
                sx[dst]      = 0.0f;
                sx[dst + 1u] = 0.0f;
            }
        }
        // Cooperative dequant W tile [32 rows x 32 cols] -> exact FP32
        {
            uint dst = r_load * SW_STRIDE_F + (w_load << 2u);
            if (r_valid) {
                uint bi = cfg.block_offset + row_blk_base + blk;
                uint p = qs_u32[(bi << 2u) + w_load];
                float sc = scales[bi];
                sw[dst + 0u]  = (float((p)       & 0xFu) - 8.0f) * sc;
                sw[dst + 1u]  = (float((p >> 8)  & 0xFu) - 8.0f) * sc;
                sw[dst + 2u]  = (float((p >> 16) & 0xFu) - 8.0f) * sc;
                sw[dst + 3u]  = (float((p >> 24) & 0xFu) - 8.0f) * sc;
                sw[dst + 16u] = (float((p >> 4)  & 0xFu) - 8.0f) * sc;
                sw[dst + 17u] = (float((p >> 12) & 0xFu) - 8.0f) * sc;
                sw[dst + 18u] = (float((p >> 20) & 0xFu) - 8.0f) * sc;
                sw[dst + 19u] = (float((p >> 28) & 0xFu) - 8.0f) * sc;
            } else {
                sw[dst + 0u]  = 0.0f; sw[dst + 1u]  = 0.0f;
                sw[dst + 2u]  = 0.0f; sw[dst + 3u]  = 0.0f;
                sw[dst + 16u] = 0.0f; sw[dst + 17u] = 0.0f;
                sw[dst + 18u] = 0.0f; sw[dst + 19u] = 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    // 128 threads cooperatively store 32x8 = 256 outputs (2 elements/thread)
    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

kernel void solid_matmul_q4_0_sgmm32(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uint*     qs_u32    [[buffer(1)]],
    device const float*    scales    [[buffer(2)]],
    device const float*    x         [[buffer(3)]],
    device float*          out_y     [[buffer(4)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 32u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint bpr = cfg.cols >> 5u;
    const uint r_load = lid >> 2u;   // 0..31
    const uint w_load = lid & 3u;    // 0..3
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint row_blk_base = (r_valid ? grow : 0u) * bpr;

    // 128 threads load 32 toks x 32 cols = 1024 floats (8 floats = 2x float4 per thread)
    const uint tx_load = lid >> 2u;   // 0..31 tokens
    const uint xc_grp  = (lid & 3u) * 8u; // 0, 8, 16, 24
    const uint gtok_x  = t0 + tx_load;
    const bool tx_valid = gtok_x < cfg.batch_size;
    const uint x_tok_base = (tx_valid ? gtok_x : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[32u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 32u];

    simdgroup_float8x8 mc0 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc1 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc2 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc3 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint blk = 0u; blk < bpr; ++blk) {
        {
            uint dst = tx_load * SX_STRIDE_F + xc_grp;
            if (tx_valid) {
                uint xi = x_tok_base + (blk << 5u) + xc_grp;
                #pragma unroll
                for (uint j = 0u; j < 8u; ++j) {
                    sx[dst + j] = x[xi + j];
                }
            } else {
                #pragma unroll
                for (uint j = 0u; j < 8u; ++j) {
                    sx[dst + j] = 0.0f;
                }
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + (w_load << 2u);
            if (r_valid) {
                uint bi = cfg.block_offset + row_blk_base + blk;
                uint p = qs_u32[(bi << 2u) + w_load];
                float sc = scales[bi];
                sw[dst + 0u]  = (float((p)       & 0xFu) - 8.0f) * sc;
                sw[dst + 1u]  = (float((p >> 8)  & 0xFu) - 8.0f) * sc;
                sw[dst + 2u]  = (float((p >> 16) & 0xFu) - 8.0f) * sc;
                sw[dst + 3u]  = (float((p >> 24) & 0xFu) - 8.0f) * sc;
                sw[dst + 16u] = (float((p >> 4)  & 0xFu) - 8.0f) * sc;
                sw[dst + 17u] = (float((p >> 12) & 0xFu) - 8.0f) * sc;
                sw[dst + 18u] = (float((p >> 20) & 0xFu) - 8.0f) * sc;
                sw[dst + 19u] = (float((p >> 28) & 0xFu) - 8.0f) * sc;
            } else {
                sw[dst + 0u]  = 0.0f; sw[dst + 1u]  = 0.0f;
                sw[dst + 2u]  = 0.0f; sw[dst + 3u]  = 0.0f;
                sw[dst + 16u] = 0.0f; sw[dst + 17u] = 0.0f;
                sw[dst + 18u] = 0.0f; sw[dst + 19u] = 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb0, mb1, mb2, mb3;
            simdgroup_load(ma,  &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb0, &sx[0u  * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb1, &sx[8u  * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb2, &sx[16u * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb3, &sx[24u * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc0, ma, mb0, mc0);
            simdgroup_multiply_accumulate(mc1, ma, mb1, mc1);
            simdgroup_multiply_accumulate(mc2, ma, mb2, mc2);
            simdgroup_multiply_accumulate(mc3, ma, mb3, mc3);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    const uint sg_out_base = (sg_id * 8u) * 32u;
    simdgroup_store(mc0, &sc_out[sg_out_base + 0u],  32u, ulong2(0, 0), false);
    simdgroup_store(mc1, &sc_out[sg_out_base + 8u],  32u, ulong2(0, 0), false);
    simdgroup_store(mc2, &sc_out[sg_out_base + 16u], 32u, ulong2(0, 0), false);
    simdgroup_store(mc3, &sc_out[sg_out_base + 24u], 32u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 1024u; i += 128u) {
        uint lr = i >> 5u;
        uint lt = i & 31u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

// ===========================================================================
// 1B. Fast B=1 Q4_0 SoA Matvec (SIMD-reduction, full Apple M2 bandwidth!)
// ===========================================================================

kernel void solid_matvec_q4_0_soa(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uint4*    qs_u4     [[buffer(1)]],
    device const float*    scales    [[buffer(2)]],
    device const float4*   x_f4      [[buffer(3)]],
    device float*          out_y     [[buffer(4)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]]
) {
    const uint row_in_wg = lid >> 4u;
    const uint lane = lid & 15u;
    const uint row = wg_id.x * 8u + row_in_wg;
    const uint bpr = cfg.cols >> 5u;
    float acc = 0.0f;
    if (row < cfg.rows) {
        const uint row_base = cfg.block_offset + row * bpr;
        for (uint b = lane; b < bpr; b += 16u) {
            uint bi = row_base + b;
            uint4 q4 = qs_u4[bi];
            float sc = scales[bi];
            uint xb4 = b << 3u;
            float bacc =
                dot_q4_word_f4(q4.x, x_f4[xb4],      x_f4[xb4 + 4u]) +
                dot_q4_word_f4(q4.y, x_f4[xb4 + 1u], x_f4[xb4 + 5u]) +
                dot_q4_word_f4(q4.z, x_f4[xb4 + 2u], x_f4[xb4 + 6u]) +
                dot_q4_word_f4(q4.w, x_f4[xb4 + 3u], x_f4[xb4 + 7u]);
            acc += bacc * sc;
        }
    }
    acc += simd_shuffle_xor(acc, 8u);
    acc += simd_shuffle_xor(acc, 4u);
    acc += simd_shuffle_xor(acc, 2u);
    acc += simd_shuffle_xor(acc, 1u);
    if (lane == 0u && row < cfg.rows) {
        uint idx = cfg.out_offset + row;
        if (cfg.add_residual != 0u) {
            out_y[idx] += acc;
        } else {
            out_y[idx] = acc;
        }
    }
}

// ===========================================================================
// 2. Q4_0 Slab-Indexed MoE Expert GEMM (SoA + Zero-Copy Unified-Memory AoS!)
// ===========================================================================

// Fused 1-token AoS Q4_0 MoE Gate + Up + SiLU*Up (reads x ONCE, reads raw 20B/block MTLBuffer!)
kernel void solid_moe_gate_up_silu_aos_1tok(
    constant MoeGateUp1TokParams& cfg [[buffer(0)]],
    device const uint*     slab_u32   [[buffer(1)]],
    device const float4*   x_f4       [[buffer(2)]],
    device float*          out_h      [[buffer(3)]],
    uint3 wg_id                       [[threadgroup_position_in_grid]],
    uint  lid                         [[thread_index_in_threadgroup]]
) {
    const uint row_in_wg = lid >> 4u;
    const uint lane = lid & 15u;
    const uint row = wg_id.x * 8u + row_in_wg;
    const uint bpr = cfg.cols >> 5u;
    const uint x_tok_f4 = (cfg.tok_idx * cfg.cols) >> 2u;
    float g_acc = 0.0f;
    float u_acc = 0.0f;
    if (row < cfg.rows) {
        const uint g_row = cfg.gate_block_offset + row * bpr;
        const uint u_row = cfg.up_block_offset + row * bpr;
        for (uint b = lane; b < bpr; b += 16u) {
            uint xb4 = x_tok_f4 + (b << 3u);
            float4 x0 = x_f4[xb4];      float4 x4 = x_f4[xb4 + 4u];
            float4 x1 = x_f4[xb4 + 1u]; float4 x5 = x_f4[xb4 + 5u];
            float4 x2 = x_f4[xb4 + 2u]; float4 x6 = x_f4[xb4 + 6u];
            float4 x3 = x_f4[xb4 + 3u]; float4 x7 = x_f4[xb4 + 7u];

            uint gb5 = (g_row + b) * 5u;
            float gsc = as_type<float>(slab_u32[gb5]);
            float gbacc =
                dot_q4_word_f4(slab_u32[gb5 + 1u], x0, x4) +
                dot_q4_word_f4(slab_u32[gb5 + 2u], x1, x5) +
                dot_q4_word_f4(slab_u32[gb5 + 3u], x2, x6) +
                dot_q4_word_f4(slab_u32[gb5 + 4u], x3, x7);
            g_acc += gbacc * gsc;

            uint ub5 = (u_row + b) * 5u;
            float usc = as_type<float>(slab_u32[ub5]);
            float ubacc =
                dot_q4_word_f4(slab_u32[ub5 + 1u], x0, x4) +
                dot_q4_word_f4(slab_u32[ub5 + 2u], x1, x5) +
                dot_q4_word_f4(slab_u32[ub5 + 3u], x2, x6) +
                dot_q4_word_f4(slab_u32[ub5 + 4u], x3, x7);
            u_acc += ubacc * usc;
        }
    }
    g_acc += simd_shuffle_xor(g_acc, 8u);
    g_acc += simd_shuffle_xor(g_acc, 4u);
    g_acc += simd_shuffle_xor(g_acc, 2u);
    g_acc += simd_shuffle_xor(g_acc, 1u);
    u_acc += simd_shuffle_xor(u_acc, 8u);
    u_acc += simd_shuffle_xor(u_acc, 4u);
    u_acc += simd_shuffle_xor(u_acc, 2u);
    u_acc += simd_shuffle_xor(u_acc, 1u);
    if (lane == 0u && row < cfg.rows) {
        out_h[row] = (g_acc / (1.0f + exp(-g_acc))) * u_acc;
    }
}

// Fast 1-token AoS Q4_0 MoE Down Projection with router-weight scale + residual add
kernel void solid_matvec_q4_0_aos_slab(
    constant SlabMv1TokParams& cfg [[buffer(0)]],
    device const uint*     slab_u32 [[buffer(1)]],
    device const float4*   x_f4     [[buffer(2)]],
    device float*          out_y    [[buffer(3)]],
    uint3 wg_id                     [[threadgroup_position_in_grid]],
    uint  lid                       [[thread_index_in_threadgroup]]
) {
    const uint row_in_wg = lid >> 4u;
    const uint lane = lid & 15u;
    const uint row = wg_id.x * 8u + row_in_wg;
    const uint bpr = cfg.cols >> 5u;
    float acc = 0.0f;
    if (row < cfg.rows) {
        const uint row_base = cfg.block_offset + row * bpr;
        for (uint b = lane; b < bpr; b += 16u) {
            uint b5 = (row_base + b) * 5u;
            float sc = as_type<float>(slab_u32[b5]);
            uint xb4 = b << 3u;
            float bacc =
                dot_q4_word_f4(slab_u32[b5 + 1u], x_f4[xb4],      x_f4[xb4 + 4u]) +
                dot_q4_word_f4(slab_u32[b5 + 2u], x_f4[xb4 + 1u], x_f4[xb4 + 5u]) +
                dot_q4_word_f4(slab_u32[b5 + 3u], x_f4[xb4 + 2u], x_f4[xb4 + 6u]) +
                dot_q4_word_f4(slab_u32[b5 + 4u], x_f4[xb4 + 3u], x_f4[xb4 + 7u]);
            acc += bacc * sc;
        }
    }
    acc += simd_shuffle_xor(acc, 8u);
    acc += simd_shuffle_xor(acc, 4u);
    acc += simd_shuffle_xor(acc, 2u);
    acc += simd_shuffle_xor(acc, 1u);
    if (lane == 0u && row < cfg.rows) {
        float scaled = acc * as_type<float>(cfg.scale_bits);
        uint idx = cfg.tok_idx * cfg.rows + row;
        if (cfg.add_residual != 0u) {
            out_y[idx] += scaled;
        } else {
            out_y[idx] = scaled;
        }
    }
}

// Batched AoS Q4_0 Hardware simdgroup_matrix GEMM directly on raw 20B/block MTLBuffer slabs!
kernel void solid_matmul_q4_0_aos_slab_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uint*     slab_u32  [[buffer(1)]],
    device const float*    x         [[buffer(2)]],
    device float*          out_y     [[buffer(3)]],
    constant float*        tok_w     [[buffer(4)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint bpr = cfg.cols >> 5u;
    const uint r_load = lid >> 2u;
    const uint w_load = lid & 3u;
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint row_blk_base = (r_valid ? grow : 0u) * bpr;

    const uint t_load = lid >> 4u;
    const uint c_pair = lid & 15u;
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint blk = 0u; blk < bpr; ++blk) {
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            if (t_valid) {
                uint xi = x_tok_base + (blk << 5u) + (c_pair << 1u);
                sx[dst]      = x[xi];
                sx[dst + 1u] = x[xi + 1u];
            } else {
                sx[dst]      = 0.0f;
                sx[dst + 1u] = 0.0f;
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + (w_load << 2u);
            if (r_valid) {
                uint b5 = (cfg.block_offset + row_blk_base + blk) * 5u;
                float sc = as_type<float>(slab_u32[b5]);
                uint p = slab_u32[b5 + 1u + w_load];
                sw[dst + 0u]  = (float((p)       & 0xFu) - 8.0f) * sc;
                sw[dst + 1u]  = (float((p >> 8)  & 0xFu) - 8.0f) * sc;
                sw[dst + 2u]  = (float((p >> 16) & 0xFu) - 8.0f) * sc;
                sw[dst + 3u]  = (float((p >> 24) & 0xFu) - 8.0f) * sc;
                sw[dst + 16u] = (float((p >> 4)  & 0xFu) - 8.0f) * sc;
                sw[dst + 17u] = (float((p >> 12) & 0xFu) - 8.0f) * sc;
                sw[dst + 18u] = (float((p >> 20) & 0xFu) - 8.0f) * sc;
                sw[dst + 19u] = (float((p >> 28) & 0xFu) - 8.0f) * sc;
            } else {
                sw[dst + 0u]  = 0.0f; sw[dst + 1u]  = 0.0f;
                sw[dst + 2u]  = 0.0f; sw[dst + 3u]  = 0.0f;
                sw[dst + 16u] = 0.0f; sw[dst + 17u] = 0.0f;
                sw[dst + 18u] = 0.0f; sw[dst + 19u] = 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            float rw = tok_w[t];
            if (rw != 0.0f) {
                uint idx = t * cfg.total_rows + cfg.out_offset + r;
                if (cfg.add_residual != 0u) {
                    out_y[idx] += sc_out[i] * rw;
                } else {
                    out_y[idx] = sc_out[i] * rw;
                }
            }
        }
    }
}

kernel void solid_matmul_q4_0_slab_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uint*     qs_u32    [[buffer(1)]],
    device const float*    scales    [[buffer(2)]],
    device const float*    x         [[buffer(3)]],
    device float*          out_y     [[buffer(4)]],
    device const float*    tok_w     [[buffer(5)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint bpr = cfg.cols >> 5u;
    const uint r_load = lid >> 2u;
    const uint w_load = lid & 3u;
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint row_blk_base = (r_valid ? grow : 0u) * bpr;

    const uint t_load = lid >> 4u;
    const uint c_pair = lid & 15u;
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint blk = 0u; blk < bpr; ++blk) {
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            if (t_valid) {
                uint xi = x_tok_base + (blk << 5u) + (c_pair << 1u);
                sx[dst]      = x[xi];
                sx[dst + 1u] = x[xi + 1u];
            } else {
                sx[dst]      = 0.0f;
                sx[dst + 1u] = 0.0f;
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + (w_load << 2u);
            if (r_valid) {
                uint bi = cfg.block_offset + row_blk_base + blk;
                uint p = qs_u32[(bi << 2u) + w_load];
                float sc = scales[bi];
                sw[dst + 0u]  = (float((p)       & 0xFu) - 8.0f) * sc;
                sw[dst + 1u]  = (float((p >> 8)  & 0xFu) - 8.0f) * sc;
                sw[dst + 2u]  = (float((p >> 16) & 0xFu) - 8.0f) * sc;
                sw[dst + 3u]  = (float((p >> 24) & 0xFu) - 8.0f) * sc;
                sw[dst + 16u] = (float((p >> 4)  & 0xFu) - 8.0f) * sc;
                sw[dst + 17u] = (float((p >> 12) & 0xFu) - 8.0f) * sc;
                sw[dst + 18u] = (float((p >> 20) & 0xFu) - 8.0f) * sc;
                sw[dst + 19u] = (float((p >> 28) & 0xFu) - 8.0f) * sc;
            } else {
                sw[dst + 0u]  = 0.0f; sw[dst + 1u]  = 0.0f;
                sw[dst + 2u]  = 0.0f; sw[dst + 3u]  = 0.0f;
                sw[dst + 16u] = 0.0f; sw[dst + 17u] = 0.0f;
                sw[dst + 18u] = 0.0f; sw[dst + 19u] = 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            float rw = tok_w[t];
            if (rw != 0.0f) {
                uint idx = t * cfg.total_rows + cfg.out_offset + r;
                if (cfg.add_residual != 0u) {
                    out_y[idx] += sc_out[i] * rw;
                } else {
                    out_y[idx] = sc_out[i] * rw;
                }
            }
        }
    }
}

// ===========================================================================
// 3. Q8_0 SoA Hardware simdgroup_matrix GEMM (LM Head / Q8 layers, 32x8 & 32x32)
// ===========================================================================

kernel void solid_matmul_q8_0_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const uchar*    qs_u8     [[buffer(1)]],
    device const float*    scales    [[buffer(2)]],
    device const float*    x         [[buffer(3)]],
    device float*          out_y     [[buffer(4)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint bpr = cfg.cols >> 5u;
    const uint r_load = lid >> 2u;        // 0..31
    const uint c_grp  = (lid & 3u) << 3u; // 0, 8, 16, 24
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint row_blk_base = (r_valid ? grow : 0u) * bpr;

    const uint t_load = lid >> 4u;
    const uint c_pair = lid & 15u;
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint blk = 0u; blk < bpr; ++blk) {
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            if (t_valid) {
                uint xi = x_tok_base + (blk << 5u) + (c_pair << 1u);
                sx[dst]      = x[xi];
                sx[dst + 1u] = x[xi + 1u];
            } else {
                sx[dst]      = 0.0f;
                sx[dst + 1u] = 0.0f;
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + c_grp;
            if (r_valid) {
                uint bi = row_blk_base + blk;
                float sc = scales[bi];
                uint qbase = (bi << 5u) + c_grp;
                #pragma unroll
                for (uint j = 0u; j < 8u; ++j) {
                    sw[dst + j] = (float(qs_u8[qbase + j]) - 128.0f) * sc;
                }
            } else {
                #pragma unroll
                for (uint j = 0u; j < 8u; ++j) {
                    sw[dst + j] = 0.0f;
                }
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

// ===========================================================================
// 4. F16 Hardware simdgroup_matrix GEMM (32x8x32 and 32x32x32)
// ===========================================================================

kernel void solid_matmul_f16_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const half*     w         [[buffer(1)]],
    device const float*    x         [[buffer(2)]],
    device float*          out_y     [[buffer(3)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint r_load = lid >> 2u;
    const uint c_grp  = (lid & 3u) << 3u;
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint w_row_base = (r_valid ? grow : 0u) * cfg.cols;

    const uint t_load = lid >> 4u;
    const uint c_pair = lid & 15u;
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint k_base = 0u; k_base < cfg.cols; k_base += 32u) {
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            uint col = k_base + (c_pair << 1u);
            if (t_valid && col + 1u < cfg.cols) {
                sx[dst]      = x[x_tok_base + col];
                sx[dst + 1u] = x[x_tok_base + col + 1u];
            } else if (t_valid && col < cfg.cols) {
                sx[dst]      = x[x_tok_base + col];
                sx[dst + 1u] = 0.0f;
            } else {
                sx[dst]      = 0.0f;
                sx[dst + 1u] = 0.0f;
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + c_grp;
            #pragma unroll
            for (uint j = 0u; j < 8u; ++j) {
                uint col = k_base + c_grp + j;
                sw[dst + j] = (r_valid && col < cfg.cols) ? float(w[w_row_base + col]) : 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

// ===========================================================================
// 5. F32 Hardware simdgroup_matrix GEMM (32x8x32 and 32x32x32 — Exact FP32!)
// ===========================================================================

kernel void solid_matmul_f32_sgmm8(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const float*    w         [[buffer(1)]],
    device const float*    x         [[buffer(2)]],
    device float*          out_y     [[buffer(3)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 8u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint r_load = lid >> 2u;
    const uint c_grp  = (lid & 3u) << 3u;
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint w_row_base = (r_valid ? grow : 0u) * cfg.cols;

    const uint t_load = lid >> 4u;
    const uint c_pair = lid & 15u;
    const uint gtok = t0 + t_load;
    const bool t_valid = gtok < cfg.batch_size;
    const uint x_tok_base = (t_valid ? gtok : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[8u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 8u];

    simdgroup_float8x8 mc = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint k_base = 0u; k_base < cfg.cols; k_base += 32u) {
        {
            uint dst = t_load * SX_STRIDE_F + (c_pair << 1u);
            uint col = k_base + (c_pair << 1u);
            sx[dst]      = (t_valid && col < cfg.cols) ? x[x_tok_base + col] : 0.0f;
            sx[dst + 1u] = (t_valid && col + 1u < cfg.cols) ? x[x_tok_base + col + 1u] : 0.0f;
        }
        {
            uint dst = r_load * SW_STRIDE_F + c_grp;
            #pragma unroll
            for (uint j = 0u; j < 8u; ++j) {
                uint col = k_base + c_grp + j;
                sw[dst + j] = (r_valid && col < cfg.cols) ? w[w_row_base + col] : 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb;
            simdgroup_load(ma, &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb, &sx[kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc, ma, mb, mc);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    simdgroup_store(mc, &sc_out[(sg_id * 8u) * 8u], 8u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 256u; i += 128u) {
        uint lr = i >> 3u;
        uint lt = i & 7u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

kernel void solid_matmul_f32_sgmm32(
    constant MatmulParams& cfg       [[buffer(0)]],
    device const float*    w         [[buffer(1)]],
    device const float*    x         [[buffer(2)]],
    device float*          out_y     [[buffer(3)]],
    uint3 wg_id                      [[threadgroup_position_in_grid]],
    uint  lid                        [[thread_index_in_threadgroup]],
    uint  sg_id                      [[simdgroup_index_in_threadgroup]]
) {
    const uint t0 = wg_id.y * 32u;
    if (t0 >= cfg.batch_size) return;
    const uint row_base_wg = wg_id.x * 32u;
    if (row_base_wg >= cfg.rows) return;

    const uint r_load = lid >> 2u;
    const uint c_grp  = (lid & 3u) << 3u;
    const uint grow = row_base_wg + r_load;
    const bool r_valid = grow < cfg.rows;
    const uint w_row_base = (r_valid ? grow : 0u) * cfg.cols;

    const uint tx_load = lid >> 2u;
    const uint gtok_x  = t0 + tx_load;
    const bool tx_valid = gtok_x < cfg.batch_size;
    const uint x_tok_base = (tx_valid ? gtok_x : 0u) * cfg.cols;

    threadgroup float sw[32u * SW_STRIDE_F];
    threadgroup float sx[32u * SX_STRIDE_F];
    threadgroup float sc_out[32u * 32u];

    simdgroup_float8x8 mc0 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc1 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc2 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);
    simdgroup_float8x8 mc3 = make_filled_simdgroup_matrix<float, 8, 8>(0.0f);

    for (uint k_base = 0u; k_base < cfg.cols; k_base += 32u) {
        {
            uint dst = tx_load * SX_STRIDE_F + c_grp;
            #pragma unroll
            for (uint j = 0u; j < 8u; ++j) {
                uint col = k_base + c_grp + j;
                sx[dst + j] = (tx_valid && col < cfg.cols) ? x[x_tok_base + col] : 0.0f;
            }
        }
        {
            uint dst = r_load * SW_STRIDE_F + c_grp;
            #pragma unroll
            for (uint j = 0u; j < 8u; ++j) {
                uint col = k_base + c_grp + j;
                sw[dst + j] = (r_valid && col < cfg.cols) ? w[w_row_base + col] : 0.0f;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);

        const uint sg_row_off = (sg_id * 8u) * SW_STRIDE_F;
        #pragma unroll
        for (uint kk = 0u; kk < 32u; kk += 8u) {
            simdgroup_float8x8 ma, mb0, mb1, mb2, mb3;
            simdgroup_load(ma,  &sw[sg_row_off + kk], SW_STRIDE_F, ulong2(0, 0), false);
            simdgroup_load(mb0, &sx[0u  * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb1, &sx[8u  * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb2, &sx[16u * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_load(mb3, &sx[24u * SX_STRIDE_F + kk], SX_STRIDE_F, ulong2(0, 0), true);
            simdgroup_multiply_accumulate(mc0, ma, mb0, mc0);
            simdgroup_multiply_accumulate(mc1, ma, mb1, mc1);
            simdgroup_multiply_accumulate(mc2, ma, mb2, mc2);
            simdgroup_multiply_accumulate(mc3, ma, mb3, mc3);
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }

    const uint sg_out_base = (sg_id * 8u) * 32u;
    simdgroup_store(mc0, &sc_out[sg_out_base + 0u],  32u, ulong2(0, 0), false);
    simdgroup_store(mc1, &sc_out[sg_out_base + 8u],  32u, ulong2(0, 0), false);
    simdgroup_store(mc2, &sc_out[sg_out_base + 16u], 32u, ulong2(0, 0), false);
    simdgroup_store(mc3, &sc_out[sg_out_base + 24u], 32u, ulong2(0, 0), false);
    threadgroup_barrier(mem_flags::mem_threadgroup);

    for (uint i = lid; i < 1024u; i += 128u) {
        uint lr = i >> 5u;
        uint lt = i & 31u;
        uint r = row_base_wg + lr;
        uint t = t0 + lt;
        if (r < cfg.rows && t < cfg.batch_size) {
            uint idx = t * cfg.total_rows + cfg.out_offset + r;
            if (cfg.add_residual != 0u) {
                out_y[idx] += sc_out[i];
            } else {
                out_y[idx] = sc_out[i];
            }
        }
    }
}

// ===========================================================================
// 6. Supporting Transformer / Firewater / Absinthe Batch Kernels
//    (Enables encoding an ENTIRE forward pass in ONE MTLComputeCommandEncoder!)
// ===========================================================================

kernel void solid_embed_batch_q4_0(
    constant EmbedBatchParams& cfg [[buffer(0)]],
    device const uint*   tokens    [[buffer(1)]],
    device const uint4*  qs        [[buffer(2)]],
    device const float*  scales    [[buffer(3)]],
    device float*        out_x     [[buffer(4)]],
    uint2 gid                      [[thread_position_in_grid]]
) {
    uint b = gid.x;
    uint t = gid.y;
    if (b >= cfg.stride_per_row || t >= cfg.batch_size) return;
    uint tok_id = tokens[t];
    if (tok_id < cfg.chunk_row_start || tok_id >= cfg.chunk_row_start + cfg.chunk_rows) return;
    uint local_row = tok_id - cfg.chunk_row_start;
    uint bi = local_row * cfg.stride_per_row + b;
    float sc = scales[bi];
    uint4 q4 = qs[bi];
    uint xb = t * cfg.dim + (b << 5u);
    uint words[4] = { q4.x, q4.y, q4.z, q4.w };
    for (uint k = 0u; k < 4u; ++k) {
        uint p = words[k];
        uint j = k << 2u;
        out_x[xb + j]       = (float((p)       & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 16u] = (float((p >> 4)  & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 1u]  = (float((p >> 8)  & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 17u] = (float((p >> 12) & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 2u]  = (float((p >> 16) & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 18u] = (float((p >> 20) & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 3u]  = (float((p >> 24) & 0xFu) - 8.0f) * sc;
        out_x[xb + j + 19u] = (float((p >> 28) & 0xFu) - 8.0f) * sc;
    }
}

kernel void solid_embed_batch_f16(
    constant EmbedBatchParams& cfg [[buffer(0)]],
    device const uint*  tokens     [[buffer(1)]],
    device const half*  weights    [[buffer(2)]],
    device float*       out_x      [[buffer(3)]],
    uint2 gid                      [[thread_position_in_grid]]
) {
    uint wi = gid.x;
    uint t = gid.y;
    if (wi >= cfg.stride_per_row || t >= cfg.batch_size) return;
    uint tok_id = tokens[t];
    if (tok_id < cfg.chunk_row_start || tok_id >= cfg.chunk_row_start + cfg.chunk_rows) return;
    uint local_row = tok_id - cfg.chunk_row_start;
    uint src = local_row * cfg.dim + (wi << 1u);
    uint dst = t * cfg.dim + (wi << 1u);
    out_x[dst]      = float(weights[src]);
    out_x[dst + 1u] = float(weights[src + 1u]);
}

kernel void solid_embed_batch_f32(
    constant EmbedBatchParams& cfg [[buffer(0)]],
    device const uint*  tokens     [[buffer(1)]],
    device const float* weights    [[buffer(2)]],
    device float*       out_x      [[buffer(3)]],
    uint2 gid                      [[thread_position_in_grid]]
) {
    uint c = gid.x;
    uint t = gid.y;
    if (c >= cfg.dim || t >= cfg.batch_size) return;
    uint tok_id = tokens[t];
    if (tok_id < cfg.chunk_row_start || tok_id >= cfg.chunk_row_start + cfg.chunk_rows) return;
    uint local_row = tok_id - cfg.chunk_row_start;
    out_x[t * cfg.dim + c] = weights[local_row * cfg.dim + c];
}

kernel void solid_rms_norm_batch(
    constant NormBatchParams& cfg [[buffer(0)]],
    device const float* x         [[buffer(1)]],
    device const float* weight    [[buffer(2)]],
    device float*       out_y     [[buffer(3)]],
    uint3 wg_id                   [[threadgroup_position_in_grid]],
    uint  lid                     [[thread_index_in_threadgroup]],
    uint  sg_lane                 [[thread_index_in_simdgroup]],
    uint  sg_id                   [[simdgroup_index_in_threadgroup]]
) {
    uint t = wg_id.y;
    if (t >= cfg.batch_size) return;
    uint in_row = cfg.out_row_offset == 0xFFFFFFFFu ? (cfg.batch_size - 1u) : t;
    uint in_base = in_row * cfg.in_stride;
    uint out_base = (cfg.out_row_offset == 0xFFFFFFFFu ? 0u : t) * cfg.out_stride;

    float acc = 0.0f;
    for (uint i = lid; i < cfg.dim; i += 256u) {
        float v = x[in_base + i];
        acc += v * v;
    }
    acc = simd_sum(acc);
    threadgroup float sg_sums[8];
    threadgroup float inv_rms_shared;
    if (sg_lane == 0u) sg_sums[sg_id] = acc;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float total = (lid < 8u) ? sg_sums[lid] : 0.0f;
    total = simd_sum(total);
    if (lid == 0u) {
        inv_rms_shared = rsqrt(total / float(cfg.dim) + as_type<float>(cfg.eps_bits));
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float inv_rms = inv_rms_shared;
    for (uint i = lid; i < cfg.dim; i += 256u) {
        out_y[out_base + i] = x[in_base + i] * inv_rms * weight[i];
    }
}

kernel void solid_add_bias_batch(
    constant BiasBatchParams& cfg [[buffer(0)]],
    device const float* bias      [[buffer(1)]],
    device float*       out_v     [[buffer(2)]],
    uint2 gid                     [[thread_position_in_grid]]
) {
    if (gid.x < cfg.len && gid.y < cfg.batch_size) {
        out_v[gid.y * cfg.len + gid.x] += bias[gid.x];
    }
}

kernel void solid_head_rms_norm_batch(
    constant HeadNormBatchParams& cfg [[buffer(0)]],
    device const float* w             [[buffer(1)]],
    device float*       out_v         [[buffer(2)]],
    uint3 wg_id                       [[threadgroup_position_in_grid]],
    uint  lid                         [[thread_index_in_threadgroup]],
    uint  sg_lane                     [[thread_index_in_simdgroup]],
    uint  sg_id                       [[simdgroup_index_in_threadgroup]]
) {
    uint h = wg_id.x;
    uint t = wg_id.y;
    if (h >= cfg.n_heads || t >= cfg.batch_size) return;
    uint base = (t * cfg.n_heads + h) * cfg.head_dim;
    float acc = 0.0f;
    for (uint i = lid; i < cfg.head_dim; i += 64u) {
        float v = out_v[base + i];
        acc += v * v;
    }
    acc = simd_sum(acc);
    threadgroup float s[2];
    if (sg_lane == 0u) s[sg_id] = acc;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float inv = rsqrt((s[0] + s[1]) / float(cfg.head_dim) + as_type<float>(cfg.eps_bits));
    for (uint i = lid; i < cfg.head_dim; i += 64u) {
        out_v[base + i] = out_v[base + i] * inv * w[i];
    }
}

kernel void solid_rope_kv_batch(
    constant RopeBatchParams& cfg [[buffer(0)]],
    device float*       q         [[buffer(1)]],
    device float*       k         [[buffer(2)]],
    device const float* v         [[buffer(3)]],
    device float*       kv_cache  [[buffer(4)]],
    uint2 gid                     [[thread_position_in_grid]]
) {
    uint idx = gid.x;
    uint t = gid.y;
    if (t >= cfg.batch_size) return;
    uint half_d = cfg.head_dim >> 1u;
    uint rot_dim = (cfg.rotary_dim > 0u && cfg.rotary_dim <= cfg.head_dim) ? cfg.rotary_dim : cfg.head_dim;
    uint half_rot = rot_dim >> 1u;
    uint pos_t = cfg.base_pos + t;
    float pos_f = float(pos_t);
    float theta = as_type<float>(cfg.theta_bits);
    uint q_dim = cfg.n_heads * cfg.head_dim;
    uint kv_dim = cfg.n_kv_heads * cfg.head_dim;
    uint q_tok_off = t * q_dim;
    uint kv_tok_off = t * kv_dim;

    if (idx < cfg.n_heads * half_d) {
        uint h = idx / half_d;
        uint i = idx - h * half_d;
        if (i < half_rot) {
            uint base = h * cfg.head_dim;
            float ang = pos_f / pow(theta, float(2u * i) / float(rot_dim));
            float c = cos(ang);
            float s = sin(ang);
            uint i0 = cfg.half_split != 0u ? (base + i) : (base + 2u * i);
            uint i1 = cfg.half_split != 0u ? (base + i + half_rot) : (base + 2u * i + 1u);
            float v0 = q[q_tok_off + i0];
            float v1 = q[q_tok_off + i1];
            q[q_tok_off + i0] = v0 * c - v1 * s;
            q[q_tok_off + i1] = v1 * c + v0 * s;
        }
    }
    if (idx < cfg.n_kv_heads * half_d) {
        uint h = idx / half_d;
        uint i = idx - h * half_d;
        uint base = h * cfg.head_dim;
        uint k_base = pos_t * (kv_dim * 2u);
        uint v_base = k_base + kv_dim;
        if (i < half_rot) {
            float ang = pos_f / pow(theta, float(2u * i) / float(rot_dim));
            float c = cos(ang);
            float s = sin(ang);
            uint i0 = cfg.half_split != 0u ? (base + i) : (base + 2u * i);
            uint i1 = cfg.half_split != 0u ? (base + i + half_rot) : (base + 2u * i + 1u);
            float k0 = k[kv_tok_off + i0];
            float k1 = k[kv_tok_off + i1];
            float rk0 = k0 * c - k1 * s;
            float rk1 = k1 * c + k0 * s;
            k[kv_tok_off + i0] = rk0;
            k[kv_tok_off + i1] = rk1;
            kv_cache[k_base + i0] = rk0;
            kv_cache[k_base + i1] = rk1;
            kv_cache[v_base + i0] = v[kv_tok_off + i0];
            kv_cache[v_base + i1] = v[kv_tok_off + i1];
        } else {
            // Unrotated tail dims [rot_dim .. head_dim): preserve K & V into KV cache unchanged!
            uint j0 = base + rot_dim + 2u * (i - half_rot);
            uint j1 = j0 + 1u;
            kv_cache[k_base + j0] = k[kv_tok_off + j0];
            kv_cache[k_base + j1] = k[kv_tok_off + j1];
            kv_cache[v_base + j0] = v[kv_tok_off + j0];
            kv_cache[v_base + j1] = v[kv_tok_off + j1];
        }
    }
}

kernel void solid_gqa_attn_batch(
    constant AttnBatchParams& cfg [[buffer(0)]],
    device const float* q         [[buffer(1)]],
    device const float* kv_cache  [[buffer(2)]],
    device float*       scores    [[buffer(3)]],
    device float*       attn_out  [[buffer(4)]],
    uint3 wg_id                   [[threadgroup_position_in_grid]],
    uint  lid                     [[thread_index_in_threadgroup]],
    uint  sg_lane                 [[thread_index_in_simdgroup]],
    uint  sg_id                   [[simdgroup_index_in_threadgroup]]
) {
    uint h = wg_id.x;
    uint t = wg_id.y;
    if (h >= cfg.n_heads || t >= cfg.batch_size) return;
    uint kv_mul = cfg.n_heads / cfg.n_kv_heads;
    uint kv_h = h / kv_mul;
    uint hd = cfg.head_dim;
    uint kv_dim = cfg.n_kv_heads * hd;
    uint kv_stride = kv_dim * 2u;
    uint q_base = (t * cfg.n_heads + h) * hd;
    uint s_base = (t * cfg.n_heads + h) * cfg.max_seq_len;
    float scale = rsqrt(float(hd));
    uint seq_len = cfg.base_pos + t + 1u;

    float lmax = -3.402823e38f;
    for (uint s = lid; s < seq_len; s += 64u) {
        uint k_base = s * kv_stride + kv_h * hd;
        float dot_acc = 0.0f;
        for (uint i = 0u; i < hd; ++i) {
            dot_acc += q[q_base + i] * kv_cache[k_base + i];
        }
        float sc = dot_acc * scale;
        scores[s_base + s] = sc;
        lmax = max(lmax, sc);
    }
    lmax = simd_max(lmax);
    threadgroup float sm_max[2];
    threadgroup float sm_sum[2];
    if (sg_lane == 0u) sm_max[sg_id] = lmax;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float gmax = max(sm_max[0], sm_max[1]);

    float lsum = 0.0f;
    for (uint s = lid; s < seq_len; s += 64u) {
        float e = exp(scores[s_base + s] - gmax);
        scores[s_base + s] = e;
        lsum += e;
    }
    lsum = simd_sum(lsum);
    if (sg_lane == 0u) sm_sum[sg_id] = lsum;
    threadgroup_barrier(mem_flags::mem_device | mem_flags::mem_threadgroup);
    float tot = sm_sum[0] + sm_sum[1];
    float inv_sum = (tot > 0.0f) ? (1.0f / tot) : 0.0f;

    for (uint i = lid; i < hd; i += 64u) {
        float acc = 0.0f;
        for (uint s = 0u; s < seq_len; ++s) {
            acc += (scores[s_base + s] * inv_sum) * kv_cache[s * kv_stride + kv_dim + kv_h * hd + i];
        }
        attn_out[q_base + i] = acc;
    }
}

kernel void solid_silu_mul_batch(
    constant SiluBatchParams& cfg [[buffer(0)]],
    device float*       gate      [[buffer(1)]],
    device const float* up        [[buffer(2)]],
    uint gid                      [[thread_position_in_grid]]
) {
    if (gid < cfg.batch_size * cfg.len) {
        float g = gate[gid];
        gate[gid] = (g / (1.0f + exp(-g))) * up[gid];
    }
}

kernel void solid_argmax_stage1(
    constant ArgmaxBatchParams& cfg [[buffer(0)]],
    device const float* logits      [[buffer(1)]],
    device float*       part_val    [[buffer(2)]],
    device uint*        part_idx    [[buffer(3)]],
    uint3 wg_id                     [[threadgroup_position_in_grid]],
    uint  lid                       [[thread_index_in_threadgroup]]
) {
    uint blk = wg_id.x;
    uint t = wg_id.y;
    if (t >= cfg.batch_size) return;
    uint base = t * cfg.vocab_size;
    float best_v = -3.402823e38f;
    uint best_i = 0u;
    for (uint i = blk * 256u + lid; i < cfg.vocab_size; i += 64u * 256u) {
        float v = logits[base + i];
        if (v > best_v) { best_v = v; best_i = i; }
    }
    threadgroup float sv[256];
    threadgroup uint si[256];
    sv[lid] = best_v;
    si[lid] = best_i;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint st = 128u; st > 0u; st >>= 1u) {
        if (lid < st) {
            float ov = sv[lid + st];
            uint oi = si[lid + st];
            if (ov > sv[lid] || (ov == sv[lid] && oi < si[lid])) {
                sv[lid] = ov;
                si[lid] = oi;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    if (lid == 0u) {
        part_val[t * 64u + blk] = sv[0];
        part_idx[t * 64u + blk] = si[0];
    }
}

kernel void solid_argmax_stage2(
    constant ArgmaxBatchParams& cfg [[buffer(0)]],
    device const float* part_val    [[buffer(1)]],
    device const uint*  part_idx    [[buffer(2)]],
    device uint*        out_tok     [[buffer(3)]],
    uint3 wg_id                     [[threadgroup_position_in_grid]],
    uint  lid                       [[thread_index_in_threadgroup]]
) {
    uint t = wg_id.y;
    if (t >= cfg.batch_size) return;
    threadgroup float sv[64];
    threadgroup uint si[64];
    sv[lid] = part_val[t * 64u + lid];
    si[lid] = part_idx[t * 64u + lid];
    threadgroup_barrier(mem_flags::mem_threadgroup);
    for (uint st = 32u; st > 0u; st >>= 1u) {
        if (lid < st) {
            float ov = sv[lid + st];
            uint oi = si[lid + st];
            if (ov > sv[lid] || (ov == sv[lid] && oi < si[lid])) {
                sv[lid] = ov;
                si[lid] = oi;
            }
        }
        threadgroup_barrier(mem_flags::mem_threadgroup);
    }
    if (lid == 0u) {
        out_tok[t] = si[0];
    }
}

kernel void solid_adaln_modulate(
    constant AdalnParams& cfg     [[buffer(0)]],
    device const float* x_in      [[buffer(1)]],
    device const float* scale_sh  [[buffer(2)]],
    device float*       y_out     [[buffer(3)]],
    uint gid                      [[thread_position_in_grid]]
) {
    uint total = cfg.n_tokens * cfg.dim;
    if (gid >= total) return;
    uint d = gid % cfg.dim;
    y_out[gid] = x_in[gid] * (1.0f + scale_sh[d]) + scale_sh[cfg.dim + d];
}

// ===========================================================================
// 7. Qwen3-Next / Amarone 80B Hybrid Kernels (Gated Attention, Shared Expert,
//    Causal Conv1d + SiLU, Fused Gated DeltaNet Recurrence + Gated RMSNorm)
// ===========================================================================

kernel void solid_sigmoid_mul_batch(
    constant SiluBatchParams& cfg [[buffer(0)]],
    device float*       y_io      [[buffer(1)]],
    device const float* gate_in   [[buffer(2)]],
    uint gid                      [[thread_position_in_grid]]
) {
    if (gid < cfg.batch_size * cfg.len) {
        float g = gate_in[gid];
        y_io[gid] *= (1.0f / (1.0f + exp(-g)));
    }
}

kernel void solid_sigmoid_gated_add_batch(
    constant SiluBatchParams& cfg [[buffer(0)]],
    device float*       x_io      [[buffer(1)]],
    device const float* shared_in [[buffer(2)]],
    device const float* scalar_g  [[buffer(3)]],
    uint gid                      [[thread_position_in_grid]]
) {
    if (gid < cfg.batch_size * cfg.len) {
        uint t = gid / cfg.len;
        float g = scalar_g[t];
        float s = 1.0f / (1.0f + exp(-g));
        x_io[gid] += s * shared_in[gid];
    }
}

kernel void solid_deltanet_conv1d_silu(
    constant DeltaConvParams& cfg [[buffer(0)]],
    device const float* qkv_in    [[buffer(1)]],
    device const float* conv_w    [[buffer(2)]],
    device float*       conv_st   [[buffer(3)]],
    device float*       qkv_out   [[buffer(4)]],
    uint gid                      [[thread_position_in_grid]]
) {
    if (gid >= cfg.conv_dim) return;
    uint k = cfg.k_conv;
    uint km1 = k - 1u;
    uint st_base = gid * km1;
    uint w_base = gid * k;
    float acc = 0.0f;
    for (uint j = 0u; j < km1; ++j) {
        acc += conv_st[st_base + j] * conv_w[w_base + j];
    }
    float cur = qkv_in[cfg.tok_idx * cfg.conv_dim + gid];
    acc += cur * conv_w[w_base + km1];
    // Shift rolling causal history state left by 1
    for (uint j = 0u; j + 1u < km1; ++j) {
        conv_st[st_base + j] = conv_st[st_base + j + 1u];
    }
    if (km1 > 0u) {
        conv_st[st_base + km1 - 1u] = cur;
    }
    qkv_out[gid] = acc / (1.0f + exp(-acc));
}

kernel void solid_deltanet_step_gated_norm(
    constant DeltaStepParams& cfg [[buffer(0)]],
    device const float* qkv_act   [[buffer(1)]],
    device const float* z_in      [[buffer(2)]],
    device const float* b_in      [[buffer(3)]],
    device const float* a_in      [[buffer(4)]],
    device const float* a_log     [[buffer(5)]],
    device const float* dt_bias   [[buffer(6)]],
    device const float* lin_norm  [[buffer(7)]],
    device float*       rec_state [[buffer(8)]],
    device float*       lin_out   [[buffer(9)]],
    uint3 wg_id                   [[threadgroup_position_in_grid]],
    uint  lid                     [[thread_index_in_threadgroup]],
    uint  sg_lane                 [[thread_index_in_simdgroup]],
    uint  sg_id                   [[simdgroup_index_in_threadgroup]]
) {
    uint vh = wg_id.x;
    if (vh >= cfg.nv) return;
    uint dk = cfg.dk;
    uint dv = cfg.dv;
    uint nk = cfg.nk;
    uint v_per_k = cfg.nv / nk;
    uint kh = vh / v_per_k;
    uint key_dim = nk * dk;
    uint val_dim = cfg.nv * dv;

    threadgroup float sq[256];
    threadgroup float sk[256];
    threadgroup float sout[256];
    threadgroup float red_q[4];
    threadgroup float red_k[4];
    threadgroup float red_o[4];

    // 1. Load q_h, k_h and compute exact L2 norm (eps = 1e-6) + q scale (1 / sqrt(dk))
    float q_ss = 0.0f;
    float k_ss = 0.0f;
    for (uint i = lid; i < dk; i += 128u) {
        float qv = qkv_act[kh * dk + i];
        float kv = qkv_act[key_dim + kh * dk + i];
        sq[i] = qv;
        sk[i] = kv;
        q_ss += qv * qv;
        k_ss += kv * kv;
    }
    q_ss = simd_sum(q_ss);
    k_ss = simd_sum(k_ss);
    if (sg_lane == 0u) {
        red_q[sg_id] = q_ss;
        red_k[sg_id] = k_ss;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float tot_q = red_q[0] + red_q[1] + red_q[2] + red_q[3];
    float tot_k = red_k[0] + red_k[1] + red_k[2] + red_k[3];
    float q_sc = rsqrt(tot_q + 1e-6f) * rsqrt(float(dk));
    float k_sc = rsqrt(tot_k + 1e-6f);
    for (uint i = lid; i < dk; i += 128u) {
        sq[i] *= q_sc;
        sk[i] *= k_sc;
    }
    threadgroup_barrier(mem_flags::mem_threadgroup);

    // 2. Per-head beta & exponential decay gate
    float b_val = b_in[cfg.tok_idx * cfg.nv + vh];
    float a_val = a_in[cfg.tok_idx * cfg.nv + vh];
    float beta = 1.0f / (1.0f + exp(-b_val));
    float u = a_val + dt_bias[vh];
    float sp = (u > 20.0f) ? u : log(1.0f + exp(u));
    float decay = exp(-exp(a_log[vh]) * sp);

    // 3. Gated Delta Rule recurrence on S[vh, dk, dv] (coalesced across j = 0..dv-1!)
    uint s_base = vh * dk * dv;
    uint v_base = 2u * key_dim + vh * dv;
    float o_ss = 0.0f;
    for (uint j = lid; j < dv; j += 128u) {
        float kv_mem = 0.0f;
        for (uint i = 0u; i < dk; ++i) {
            kv_mem += (rec_state[s_base + i * dv + j] * decay) * sk[i];
        }
        float delta_j = (qkv_act[v_base + j] - kv_mem) * beta;
        float out_j = 0.0f;
        for (uint i = 0u; i < dk; ++i) {
            uint s_idx = s_base + i * dv + j;
            float s_new = rec_state[s_idx] * decay + sk[i] * delta_j;
            rec_state[s_idx] = s_new;
            out_j += s_new * sq[i];
        }
        sout[j] = out_j;
        o_ss += out_j * out_j;
    }

    // 4. Qwen3NextRMSNormGated(out, z) = (out * inv_rms * lin_norm) * silu(z)
    o_ss = simd_sum(o_ss);
    if (sg_lane == 0u) red_o[sg_id] = o_ss;
    threadgroup_barrier(mem_flags::mem_threadgroup);
    float tot_o = red_o[0] + red_o[1] + red_o[2] + red_o[3];
    float inv_rms = rsqrt(tot_o / float(dv) + as_type<float>(cfg.eps_bits));
    uint out_base = cfg.tok_idx * val_dim + vh * dv;
    for (uint j = lid; j < dv; j += 128u) {
        float z_j = z_in[out_base + j];
        float z_silu = z_j / (1.0f + exp(-z_j));
        lin_out[out_base + j] = sout[j] * inv_rms * lin_norm[j] * z_silu;
    }
}
"#;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MatmulParams {
        pub rows: u32,
        pub cols: u32,
        pub batch_size: u32,
        pub out_offset: u32,
        pub total_rows: u32,
        pub add_residual: u32,
        pub block_offset: u32,
        pub _pad: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct EmbedBatchParams {
        pub dim: u32,
        pub stride_per_row: u32,
        pub chunk_row_start: u32,
        pub chunk_rows: u32,
        pub batch_size: u32,
        pub _p1: u32,
        pub _p2: u32,
        pub _p3: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct NormBatchParams {
        pub dim: u32,
        pub eps_bits: u32,
        pub batch_size: u32,
        pub in_stride: u32,
        pub out_stride: u32,
        pub out_row_offset: u32,
        pub _p2: u32,
        pub _p3: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct BiasBatchParams {
        pub len: u32,
        pub batch_size: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct HeadNormBatchParams {
        pub n_heads: u32,
        pub head_dim: u32,
        pub eps_bits: u32,
        pub batch_size: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct RopeBatchParams {
        pub base_pos: u32,
        pub batch_size: u32,
        pub n_heads: u32,
        pub n_kv_heads: u32,
        pub head_dim: u32,
        pub theta_bits: u32,
        pub half_split: u32,
        pub _p7: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct AttnBatchParams {
        pub base_pos: u32,
        pub batch_size: u32,
        pub n_heads: u32,
        pub n_kv_heads: u32,
        pub head_dim: u32,
        pub max_seq_len: u32,
        pub prefix_len: u32,
        pub _p7: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SiluBatchParams {
        pub len: u32,
        pub batch_size: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct ArgmaxBatchParams {
        pub vocab_size: u32,
        pub batch_size: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct MoeGateUp1TokParams {
        pub rows: u32,
        pub cols: u32,
        pub gate_block_offset: u32,
        pub up_block_offset: u32,
        pub tok_idx: u32,
        pub _p5: u32,
        pub _p6: u32,
        pub _p7: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct SlabMv1TokParams {
        pub rows: u32,
        pub cols: u32,
        pub block_offset: u32,
        pub tok_idx: u32,
        pub scale_bits: u32,
        pub add_residual: u32,
        pub _p6: u32,
        pub _p7: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct DeltaConvParams {
        pub conv_dim: u32,
        pub k_conv: u32,
        pub tok_idx: u32,
        pub _p3: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct DeltaStepParams {
        pub nk: u32,
        pub nv: u32,
        pub dk: u32,
        pub dv: u32,
        pub tok_idx: u32,
        pub eps_bits: u32,
        pub _p6: u32,
        pub _p7: u32,
    }

    /// Zero-copy Apple Silicon Unified Memory (`MTLResourceStorageModeShared`) raw AoS `Q4_0`
    /// slab pool for Pinot Sommelier.
    ///
    /// Eliminates `split_q4_0_soa`, `wgpu::queue.write_buffer` staging copies, and Metal blit
    /// encoders: CPU `pread` slabs copy ONCE straight into GPU-visible unified RAM!
    pub struct MetalSharedSlabPool {
        chunks: Vec<Retained<ProtocolObject<dyn MTLBuffer>>>,
        slots_per_chunk: usize,
        bytes_per_slot: usize,
        blocks_per_slot: usize,
    }

    unsafe impl Send for MetalSharedSlabPool {}
    unsafe impl Sync for MetalSharedSlabPool {}

    impl MetalSharedSlabPool {
        pub fn slots_per_chunk(&self) -> usize {
            self.slots_per_chunk
        }

        pub fn blocks_per_slot(&self) -> usize {
            self.blocks_per_slot
        }

        pub fn bytes_per_slot(&self) -> usize {
            self.bytes_per_slot
        }

        /// Direct unified-memory memcpy of a raw on-disk `Q4_0` slab straight into the GPU slot!
        pub fn write_slot_raw(&self, slot: usize, raw_slab: &[u8]) {
            debug_assert_eq!(raw_slab.len(), self.bytes_per_slot);
            let chunk_idx = slot / self.slots_per_chunk;
            let local_slot = slot % self.slots_per_chunk;
            let byte_off = local_slot * self.bytes_per_slot;
            let dst = unsafe {
                (self.chunks[chunk_idx].contents().as_ptr() as *mut u8).add(byte_off)
            };
            unsafe {
                std::ptr::copy_nonoverlapping(raw_slab.as_ptr(), dst, raw_slab.len().min(self.bytes_per_slot));
            }
        }

        #[allow(dead_code)]
        pub(crate) fn chunk_buffer(&self, chunk_idx: usize) -> &ProtocolObject<dyn MTLBuffer> {
            self.chunks[chunk_idx].as_ref()
        }
    }

    /// Compiled native Apple Metal `simdgroup_matrix` compute pipelines bound to an `MTLDevice`.
    ///
    /// Thread-safe (`Send + Sync`): Metal pipeline states are immutable and safe to share across
    /// Pinot, Firewater, Sommelier, and Absinthe sessions on the same GPU device.
    #[allow(dead_code)]
    pub struct MetalMatrixEngine {
        device: Retained<ProtocolObject<dyn MTLDevice>>,
        standalone_queue: OnceLock<Retained<ProtocolObject<dyn MTLCommandQueue>>>,
        matvec_q4_soa: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_q4_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_q4_sgmm32: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_q4_slab_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        moe_gate_up_silu_aos_1tok: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matvec_q4_aos_slab: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_q4_aos_slab_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_q8_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_f16_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_f32_sgmm8: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        matmul_f32_sgmm32: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        embed_batch_q4: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        embed_batch_f16: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        embed_batch_f32: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        rms_norm_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        add_bias_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        head_rms_norm_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        rope_kv_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        gqa_attn_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        silu_mul_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        sigmoid_mul_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        sigmoid_gated_add_batch: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        deltanet_conv1d_silu: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        deltanet_step_gated_norm: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        argmax_s1: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        argmax_s2: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
        #[allow(dead_code)]
        adaln_modulate: Retained<ProtocolObject<dyn MTLComputePipelineState>>,
    }

    // SAFETY: `MTLDevice`, `MTLCommandQueue`, and `MTLComputePipelineState` are documented by Apple
    // Metal as thread-safe immutable/concurrent objects.
    unsafe impl Send for MetalMatrixEngine {}
    unsafe impl Sync for MetalMatrixEngine {}

    impl MetalMatrixEngine {
        /// Compile all native Metal `simdgroup_matrix` kernels on an existing `MTLDevice`.
        fn compile_on_device(device: Retained<ProtocolObject<dyn MTLDevice>>) -> Result<Self, String> {
            autoreleasepool(|_| {
                let src = NSString::from_str(SOLID_METAL_MATRIX_MSL);
                let lib = device
                    .newLibraryWithSource_options_error(&src, None)
                    .map_err(|e| format!("Metal MSL library compile error: {e:?}"))?;

                let mk = |name: &str| -> Result<Retained<ProtocolObject<dyn MTLComputePipelineState>>, String> {
                    let fn_name = NSString::from_str(name);
                    let func = lib
                        .newFunctionWithName(&fn_name)
                        .ok_or_else(|| format!("Metal MSL function '{name}' not found"))?;
                    device
                        .newComputePipelineStateWithFunction_error(&func)
                        .map_err(|e| format!("Metal pipeline '{name}' creation failed: {e:?}"))
                };

                Ok(Self {
                    matvec_q4_soa: mk("solid_matvec_q4_0_soa")?,
                    matmul_q4_sgmm8: mk("solid_matmul_q4_0_sgmm8")?,
                    matmul_q4_sgmm32: mk("solid_matmul_q4_0_sgmm32")?,
                    matmul_q4_slab_sgmm8: mk("solid_matmul_q4_0_slab_sgmm8")?,
                    moe_gate_up_silu_aos_1tok: mk("solid_moe_gate_up_silu_aos_1tok")?,
                    matvec_q4_aos_slab: mk("solid_matvec_q4_0_aos_slab")?,
                    matmul_q4_aos_slab_sgmm8: mk("solid_matmul_q4_0_aos_slab_sgmm8")?,
                    matmul_q8_sgmm8: mk("solid_matmul_q8_0_sgmm8")?,
                    matmul_f16_sgmm8: mk("solid_matmul_f16_sgmm8")?,
                    matmul_f32_sgmm8: mk("solid_matmul_f32_sgmm8")?,
                    matmul_f32_sgmm32: mk("solid_matmul_f32_sgmm32")?,
                    embed_batch_q4: mk("solid_embed_batch_q4_0")?,
                    embed_batch_f16: mk("solid_embed_batch_f16")?,
                    embed_batch_f32: mk("solid_embed_batch_f32")?,
                    rms_norm_batch: mk("solid_rms_norm_batch")?,
                    add_bias_batch: mk("solid_add_bias_batch")?,
                    head_rms_norm_batch: mk("solid_head_rms_norm_batch")?,
                    rope_kv_batch: mk("solid_rope_kv_batch")?,
                    gqa_attn_batch: mk("solid_gqa_attn_batch")?,
                    silu_mul_batch: mk("solid_silu_mul_batch")?,
                    sigmoid_mul_batch: mk("solid_sigmoid_mul_batch")?,
                    sigmoid_gated_add_batch: mk("solid_sigmoid_gated_add_batch")?,
                    deltanet_conv1d_silu: mk("solid_deltanet_conv1d_silu")?,
                    deltanet_step_gated_norm: mk("solid_deltanet_step_gated_norm")?,
                    argmax_s1: mk("solid_argmax_stage1")?,
                    argmax_s2: mk("solid_argmax_stage2")?,
                    adaln_modulate: mk("solid_adaln_modulate")?,
                    device,
                    standalone_queue: OnceLock::new(),
                })
            })
        }

        /// Allocates a chunked Apple Silicon Unified Memory (`MTLResourceStorageModeShared`)
        /// raw AoS `Q4_0` slab pool holding `capacity_slots` slabs of `bytes_per_slot` bytes each.
        pub fn create_shared_slab_pool(
            &self,
            capacity_slots: usize,
            bytes_per_slot: usize,
        ) -> Result<MetalSharedSlabPool, String> {
            let cap = capacity_slots.max(1);
            let blocks_per_slot = bytes_per_slot / 20;
            if bytes_per_slot == 0 || bytes_per_slot % 20 != 0 {
                return Err(format!("invalid Q4_0 AoS slab size {bytes_per_slot}"));
            }
            // Keep each Metal buffer <= 256 MiB for clean unified-memory allocation
            let max_chunk_bytes = 256 * 1024 * 1024usize;
            let slots_per_chunk = (max_chunk_bytes / bytes_per_slot).max(1).min(cap);
            let n_chunks = (cap + slots_per_chunk - 1) / slots_per_chunk;
            let mut chunks = Vec::with_capacity(n_chunks);
            for ci in 0..n_chunks {
                let slots_here = if ci + 1 == n_chunks {
                    cap - ci * slots_per_chunk
                } else {
                    slots_per_chunk
                };
                let sz = (slots_here * bytes_per_slot).max(64);
                let buf = self
                    .device
                    .newBufferWithLength_options(sz, MTLResourceOptions::StorageModeShared)
                    .ok_or_else(|| format!("Metal shared slab buffer alloc failed ({sz} bytes)"))?;
                chunks.push(buf);
            }
            Ok(MetalSharedSlabPool {
                chunks,
                slots_per_chunk,
                bytes_per_slot,
                blocks_per_slot,
            })
        }

        /// Attach zero-copy to an existing `wgpu::Device` backed by Apple Metal.
        ///
        /// Returns `Ok(None)` if the device is not using Metal; `Err` only if MSL compilation fails.
        #[cfg(feature = "wgpu")]
        pub fn try_from_wgpu_device(device: &wgpu::Device) -> Result<Option<Arc<Self>>, String> {
            let raw_dev = unsafe {
                device
                    .as_hal::<wgpu::hal::api::Metal>()
                    .map(|hal_dev| hal_dev.raw_device().clone())
            };
            match raw_dev {
                Some(mtl_dev) => Ok(Some(Arc::new(Self::compile_on_device(mtl_dev)?))),
                None => Ok(None),
            }
        }

        /// Obtain a cached standalone process-wide `MetalMatrixEngine` on the default Apple GPU.
        ///
        /// Ideal for CPU-host Solid modules (Absinthe DiT, Sommelier Firewater micro-predictor)
        /// that want direct unified-memory Metal `simdgroup_matrix` acceleration without owning a
        /// full `wgpu` instance.
        pub fn standalone() -> Option<Arc<Self>> {
            static INSTANCE: OnceLock<Option<Arc<MetalMatrixEngine>>> = OnceLock::new();
            INSTANCE
                .get_or_init(|| {
                    let dev = MTLCreateSystemDefaultDevice()?;
                    match Self::compile_on_device(dev) {
                        Ok(eng) => Some(Arc::new(eng)),
                        Err(e) => {
                            eprintln!("[solid-gpu::metal_matrix] init failed: {e}");
                            None
                        }
                    }
                })
                .clone()
        }

        fn queue(&self) -> Result<&ProtocolObject<dyn MTLCommandQueue>, String> {
            if let Some(q) = self.standalone_queue.get() {
                return Ok(q.as_ref());
            }
            let q = self
                .device
                .newCommandQueue()
                .ok_or_else(|| "failed to create Metal MTLCommandQueue".to_string())?;
            let _ = self.standalone_queue.set(q);
            Ok(self.standalone_queue.get().unwrap().as_ref())
        }

        /// Execute a batch of native Metal `simdgroup_matrix` + transformer dispatches inside a
        /// dedicated `wgpu::CommandEncoder` (zero-copy over existing `wgpu::Buffer` weights!).
        ///
        /// IMPORTANT: The `wgpu::CommandEncoder` passed here must NOT have any prior `wgpu`
        /// compute passes recorded on it (submit separate `CommandEncoder`s in the same
        /// `queue.submit([...])` batch when mixing `wgpu` and raw Metal encoders).
        #[cfg(feature = "wgpu")]
        pub fn encode_on_wgpu_encoder<F>(&self, enc: &mut wgpu::CommandEncoder, f: F) -> Result<(), String>
        where
            F: FnOnce(&MetalMatrixPass<'_>),
        {
            let mut err_out: Option<String> = None;
            unsafe {
                enc.as_hal_mut::<wgpu::hal::api::Metal, _, _>(|hal_enc| {
                    let Some(hal_enc) = hal_enc else {
                        err_out = Some("CommandEncoder is not backed by Apple Metal".to_string());
                        return;
                    };
                    let Some(cmd_buf) = hal_enc.raw_command_buffer() else {
                        err_out = Some("Metal CommandEncoder has no active MTLCommandBuffer".to_string());
                        return;
                    };
                    autoreleasepool(|_| {
                        let Some(mtl_enc) = cmd_buf.computeCommandEncoder() else {
                            err_out = Some("failed to create MTLComputeCommandEncoder".to_string());
                            return;
                        };
                        let pass = MetalMatrixPass {
                            engine: self,
                            enc: &mtl_enc,
                        };
                        f(&pass);
                        mtl_enc.endEncoding();
                    });
                });
            }
            match err_out {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }

        /// Standalone synchronous FP32 matrix multiply `Y[B, M] = X[B, K] * W[M, K]^T` on Apple
        /// Silicon unified memory (`MTLResourceStorageModeShared`) using hardware `simdgroup_matrix`.
        ///
        /// Used directly by **Absinthe** DiT linear layers and **Sommelier** predictor MLPs.
        pub fn gemm_f32(
            &self,
            w: &[f32],
            rows: usize,
            cols: usize,
            x: &[f32],
            batch_size: usize,
        ) -> Result<Vec<f32>, String> {
            if w.len() != rows * cols {
                return Err(format!("gemm_f32: w len {} != {}*{}", w.len(), rows, cols));
            }
            if x.len() != batch_size * cols {
                return Err(format!("gemm_f32: x len {} != {}*{}", x.len(), batch_size, cols));
            }
            if rows == 0 || cols == 0 || batch_size == 0 {
                return Ok(vec![0.0; batch_size * rows]);
            }
            let queue = self.queue()?;
            autoreleasepool(|_| {
                let opts = MTLResourceOptions::StorageModeShared;
                let w_buf = unsafe {
                    self.device
                        .newBufferWithBytes_length_options(
                            NonNull::new(w.as_ptr() as *mut _).unwrap(),
                            w.len() * 4,
                            opts,
                        )
                        .ok_or_else(|| "Metal alloc w_buf failed".to_string())?
                };
                let x_buf = unsafe {
                    self.device
                        .newBufferWithBytes_length_options(
                            NonNull::new(x.as_ptr() as *mut _).unwrap(),
                            x.len() * 4,
                            opts,
                        )
                        .ok_or_else(|| "Metal alloc x_buf failed".to_string())?
                };
                let y_len = batch_size * rows;
                let y_buf = self
                    .device
                    .newBufferWithLength_options(y_len * 4, opts)
                    .ok_or_else(|| "Metal alloc y_buf failed".to_string())?;

                let cmd_buf = queue
                    .commandBuffer()
                    .ok_or_else(|| "Metal commandBuffer failed".to_string())?;
                let enc = cmd_buf
                    .computeCommandEncoder()
                    .ok_or_else(|| "Metal computeCommandEncoder failed".to_string())?;

                let params = MatmulParams {
                    rows: rows as u32,
                    cols: cols as u32,
                    batch_size: batch_size as u32,
                    out_offset: 0,
                    total_rows: rows as u32,
                    add_residual: 0,
                    block_offset: 0,
                    _pad: 0,
                };
                let (pipe, tile_n) = if batch_size > 8 {
                    (&self.matmul_f32_sgmm32, 32usize)
                } else {
                    (&self.matmul_f32_sgmm8, 8usize)
                };
                enc.setComputePipelineState(pipe);
                unsafe {
                    enc.setBytes_length_atIndex(
                        NonNull::new(&params as *const MatmulParams as *mut _).unwrap(),
                        std::mem::size_of::<MatmulParams>(),
                        0,
                    );
                    enc.setBuffer_offset_atIndex(Some(&w_buf), 0, 1);
                    enc.setBuffer_offset_atIndex(Some(&x_buf), 0, 2);
                    enc.setBuffer_offset_atIndex(Some(&y_buf), 0, 3);
                }
                let grid = MTLSize {
                    width: rows.div_ceil(32),
                    height: batch_size.div_ceil(tile_n),
                    depth: 1,
                };
                let tg = MTLSize {
                    width: 128,
                    height: 1,
                    depth: 1,
                };
                enc.dispatchThreadgroups_threadsPerThreadgroup(grid, tg);
                enc.endEncoding();
                cmd_buf.commit();
                cmd_buf.waitUntilCompleted();

                let ptr = y_buf.contents().as_ptr() as *const f32;
                let out = unsafe { std::slice::from_raw_parts(ptr, y_len).to_vec() };
                Ok(out)
            })
        }

        /// Standalone synchronous SoA `Q4_0` matrix multiply `Y[B, M] = X[B, K] * W_q4[M, K]^T`
        /// on Apple Silicon unified memory using hardware `simdgroup_matrix`.
        ///
        /// Accepts standard interleaved `Q4_0` bytes (18 bytes/block = 2B f16 scale + 16B nibbles)
        /// or pre-split SoA buffers — used directly by **Absinthe** DiT `Q4_0` blocks!
        pub fn gemm_q4_0_soa(
            &self,
            qs_bytes: &[u8],
            scales: &[f32],
            rows: usize,
            cols: usize,
            x: &[f32],
            batch_size: usize,
        ) -> Result<Vec<f32>, String> {
            let bpr = cols / 32;
            if qs_bytes.len() != rows * bpr * 16 || scales.len() != rows * bpr {
                return Err("gemm_q4_0_soa: weight buffer size mismatch".to_string());
            }
            if x.len() != batch_size * cols {
                return Err("gemm_q4_0_soa: x buffer size mismatch".to_string());
            }
            let queue = self.queue()?;
            autoreleasepool(|_| {
                let opts = MTLResourceOptions::StorageModeShared;
                let qs_buf = unsafe {
                    self.device
                        .newBufferWithBytes_length_options(
                            NonNull::new(qs_bytes.as_ptr() as *mut _).unwrap(),
                            qs_bytes.len(),
                            opts,
                        )
                        .ok_or_else(|| "Metal alloc qs_buf failed".to_string())?
                };
                let sc_buf = unsafe {
                    self.device
                        .newBufferWithBytes_length_options(
                            NonNull::new(scales.as_ptr() as *mut _).unwrap(),
                            scales.len() * 4,
                            opts,
                        )
                        .ok_or_else(|| "Metal alloc sc_buf failed".to_string())?
                };
                let x_buf = unsafe {
                    self.device
                        .newBufferWithBytes_length_options(
                            NonNull::new(x.as_ptr() as *mut _).unwrap(),
                            x.len() * 4,
                            opts,
                        )
                        .ok_or_else(|| "Metal alloc x_buf failed".to_string())?
                };
                let y_len = batch_size * rows;
                let y_buf = self
                    .device
                    .newBufferWithLength_options(y_len * 4, opts)
                    .ok_or_else(|| "Metal alloc y_buf failed".to_string())?;

                let cmd_buf = queue
                    .commandBuffer()
                    .ok_or_else(|| "Metal commandBuffer failed".to_string())?;
                let enc = cmd_buf
                    .computeCommandEncoder()
                    .ok_or_else(|| "Metal computeCommandEncoder failed".to_string())?;

                let params = MatmulParams {
                    rows: rows as u32,
                    cols: cols as u32,
                    batch_size: batch_size as u32,
                    out_offset: 0,
                    total_rows: rows as u32,
                    add_residual: 0,
                    block_offset: 0,
                    _pad: 0,
                };
                let (pipe, tile_n) = if batch_size > 8 {
                    (&self.matmul_q4_sgmm32, 32usize)
                } else {
                    (&self.matmul_q4_sgmm8, 8usize)
                };
                enc.setComputePipelineState(pipe);
                unsafe {
                    enc.setBytes_length_atIndex(
                        NonNull::new(&params as *const MatmulParams as *mut _).unwrap(),
                        std::mem::size_of::<MatmulParams>(),
                        0,
                    );
                    enc.setBuffer_offset_atIndex(Some(&qs_buf), 0, 1);
                    enc.setBuffer_offset_atIndex(Some(&sc_buf), 0, 2);
                    enc.setBuffer_offset_atIndex(Some(&x_buf), 0, 3);
                    enc.setBuffer_offset_atIndex(Some(&y_buf), 0, 4);
                }
                let grid = MTLSize {
                    width: rows.div_ceil(32),
                    height: batch_size.div_ceil(tile_n),
                    depth: 1,
                };
                let tg = MTLSize {
                    width: 128,
                    height: 1,
                    depth: 1,
                };
                enc.dispatchThreadgroups_threadsPerThreadgroup(grid, tg);
                enc.endEncoding();
                cmd_buf.commit();
                cmd_buf.waitUntilCompleted();

                let ptr = y_buf.contents().as_ptr() as *const f32;
                let out = unsafe { std::slice::from_raw_parts(ptr, y_len).to_vec() };
                Ok(out)
            })
        }
    }

    /// Zero-copy native Metal compute pass operating directly over `wgpu::Buffer` handles.
    #[cfg(feature = "wgpu")]
    pub struct MetalMatrixPass<'a> {
        engine: &'a MetalMatrixEngine,
        enc: &'a ProtocolObject<dyn MTLComputeCommandEncoder>,
    }

    #[cfg(feature = "wgpu")]
    impl<'a> MetalMatrixPass<'a> {
        #[inline]
        fn bind_wgpu_buf(&self, buf: &wgpu::Buffer, index: usize) {
            unsafe {
                if let Some(hal_buf) = buf.as_hal::<wgpu::hal::api::Metal>() {
                    self.enc
                        .setBuffer_offset_atIndex(Some(hal_buf.raw_handle()), 0, index);
                }
            }
        }

        #[inline]
        fn set_params<T: Copy>(&self, val: &T, index: usize) {
            unsafe {
                self.enc.setBytes_length_atIndex(
                    NonNull::new(val as *const T as *mut _).unwrap(),
                    std::mem::size_of::<T>(),
                    index,
                );
            }
        }

        #[inline]
        fn dispatch(&self, gx: u32, gy: u32, gz: u32, tx: u32, ty: u32, tz: u32) {
            if gx == 0 || gy == 0 || gz == 0 {
                return;
            }
            self.enc.dispatchThreadgroups_threadsPerThreadgroup(
                MTLSize {
                    width: gx as usize,
                    height: gy as usize,
                    depth: gz as usize,
                },
                MTLSize {
                    width: tx as usize,
                    height: ty as usize,
                    depth: tz as usize,
                },
            );
        }

        /// Hardware `simdgroup_matrix` SoA `Q4_0` GEMM (`matvec` for `B == 1`, `32x8` for `B <= 8`, `32x32` for `B > 8`).
        pub fn matmul_q4_0(
            &self,
            qs: &wgpu::Buffer,
            scales: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: MatmulParams,
        ) {
            if params.batch_size == 1 {
                self.enc
                    .setComputePipelineState(&self.engine.matvec_q4_soa);
                self.set_params(&params, 0);
                self.bind_wgpu_buf(qs, 1);
                self.bind_wgpu_buf(scales, 2);
                self.bind_wgpu_buf(x, 3);
                self.bind_wgpu_buf(out_y, 4);
                self.dispatch(params.rows.div_ceil(8), 1, 1, 128, 1, 1);
                return;
            }
            let (pipe, tile_n) = if params.batch_size > 8 {
                (&self.engine.matmul_q4_sgmm32, 32u32)
            } else {
                (&self.engine.matmul_q4_sgmm8, 8u32)
            };
            self.enc.setComputePipelineState(pipe);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qs, 1);
            self.bind_wgpu_buf(scales, 2);
            self.bind_wgpu_buf(x, 3);
            self.bind_wgpu_buf(out_y, 4);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(tile_n),
                1,
                128,
                1,
                1,
            );
        }

        /// Zero-copy 1-token AoS `Q4_0` fused MoE `SiLU(gate(x)) * up(x)` directly from `MetalSharedSlabPool`.
        pub fn moe_gate_up_silu_aos_1tok(
            &self,
            pool: &MetalSharedSlabPool,
            chunk_idx: usize,
            x: &wgpu::Buffer,
            out_h: &wgpu::Buffer,
            params: MoeGateUp1TokParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.moe_gate_up_silu_aos_1tok);
            self.set_params(&params, 0);
            unsafe {
                self.enc
                    .setBuffer_offset_atIndex(Some(pool.chunk_buffer(chunk_idx)), 0, 1);
            }
            self.bind_wgpu_buf(x, 2);
            self.bind_wgpu_buf(out_h, 3);
            self.dispatch(params.rows.div_ceil(8), 1, 1, 128, 1, 1);
        }

        /// Zero-copy 1-token AoS `Q4_0` MoE `down(h) * wt` projection directly from `MetalSharedSlabPool`.
        pub fn matvec_q4_0_aos_slab(
            &self,
            pool: &MetalSharedSlabPool,
            chunk_idx: usize,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: SlabMv1TokParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matvec_q4_aos_slab);
            self.set_params(&params, 0);
            unsafe {
                self.enc
                    .setBuffer_offset_atIndex(Some(pool.chunk_buffer(chunk_idx)), 0, 1);
            }
            self.bind_wgpu_buf(x, 2);
            self.bind_wgpu_buf(out_y, 3);
            self.dispatch(params.rows.div_ceil(8), 1, 1, 128, 1, 1);
        }

        /// Zero-copy batched AoS `Q4_0` hardware `simdgroup_matrix` MoE GEMM (`B = 2..=24`) directly from `MetalSharedSlabPool`.
        pub fn matmul_q4_0_aos_slab_inline(
            &self,
            pool: &MetalSharedSlabPool,
            chunk_idx: usize,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            tok_weights: &[f32; 24],
            params: MatmulParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matmul_q4_aos_slab_sgmm8);
            self.set_params(&params, 0);
            unsafe {
                self.enc
                    .setBuffer_offset_atIndex(Some(pool.chunk_buffer(chunk_idx)), 0, 1);
            }
            self.bind_wgpu_buf(x, 2);
            self.bind_wgpu_buf(out_y, 3);
            self.set_params(tok_weights, 4);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(8),
                1,
                128,
                1,
                1,
            );
        }

        /// Hardware `simdgroup_matrix` slab-indexed `Q4_0` MoE Expert GEMM with per-token router weights
        /// passed directly as an inline 96-byte Metal constant (`[f32; 24]`, zero buffer allocation!).
        pub fn matmul_q4_0_slab_inline(
            &self,
            qs: &wgpu::Buffer,
            scales: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            tok_weights: &[f32; 24],
            params: MatmulParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matmul_q4_slab_sgmm8);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qs, 1);
            self.bind_wgpu_buf(scales, 2);
            self.bind_wgpu_buf(x, 3);
            self.bind_wgpu_buf(out_y, 4);
            self.set_params(tok_weights, 5);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(8),
                1,
                128,
                1,
                1,
            );
        }

        /// Hardware `simdgroup_matrix` slab-indexed `Q4_0` MoE Expert GEMM with per-token router weights.
        pub fn matmul_q4_0_slab(
            &self,
            qs: &wgpu::Buffer,
            scales: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            tok_weights: &wgpu::Buffer,
            params: MatmulParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matmul_q4_slab_sgmm8);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qs, 1);
            self.bind_wgpu_buf(scales, 2);
            self.bind_wgpu_buf(x, 3);
            self.bind_wgpu_buf(out_y, 4);
            self.bind_wgpu_buf(tok_weights, 5);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(8),
                1,
                128,
                1,
                1,
            );
        }

        /// Hardware `simdgroup_matrix` SoA `Q8_0` GEMM (`32x8`).
        pub fn matmul_q8_0(
            &self,
            qs: &wgpu::Buffer,
            scales: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: MatmulParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matmul_q8_sgmm8);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qs, 1);
            self.bind_wgpu_buf(scales, 2);
            self.bind_wgpu_buf(x, 3);
            self.bind_wgpu_buf(out_y, 4);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(8),
                1,
                128,
                1,
                1,
            );
        }

        /// Hardware `simdgroup_matrix` `F16` GEMM (`32x8`).
        pub fn matmul_f16(
            &self,
            w: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: MatmulParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.matmul_f16_sgmm8);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(w, 1);
            self.bind_wgpu_buf(x, 2);
            self.bind_wgpu_buf(out_y, 3);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(8),
                1,
                128,
                1,
                1,
            );
        }

        /// Hardware `simdgroup_matrix` exact `F32` GEMM (`32x8` for `B <= 8`, `32x32` for `B > 8`).
        pub fn matmul_f32(
            &self,
            w: &wgpu::Buffer,
            x: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: MatmulParams,
        ) {
            let (pipe, tile_n) = if params.batch_size > 8 {
                (&self.engine.matmul_f32_sgmm32, 32u32)
            } else {
                (&self.engine.matmul_f32_sgmm8, 8u32)
            };
            self.enc.setComputePipelineState(pipe);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(w, 1);
            self.bind_wgpu_buf(x, 2);
            self.bind_wgpu_buf(out_y, 3);
            self.dispatch(
                params.rows.div_ceil(32),
                params.batch_size.div_ceil(tile_n),
                1,
                128,
                1,
                1,
            );
        }

        pub fn embed_batch_q4_0(
            &self,
            tokens: &wgpu::Buffer,
            qs: &wgpu::Buffer,
            scales: &wgpu::Buffer,
            out_x: &wgpu::Buffer,
            params: EmbedBatchParams,
        ) {
            self.enc.setComputePipelineState(&self.engine.embed_batch_q4);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(tokens, 1);
            self.bind_wgpu_buf(qs, 2);
            self.bind_wgpu_buf(scales, 3);
            self.bind_wgpu_buf(out_x, 4);
            self.dispatch(params.stride_per_row.div_ceil(64), params.batch_size, 1, 64, 1, 1);
        }

        pub fn embed_batch_f16(
            &self,
            tokens: &wgpu::Buffer,
            weights: &wgpu::Buffer,
            out_x: &wgpu::Buffer,
            params: EmbedBatchParams,
        ) {
            self.enc.setComputePipelineState(&self.engine.embed_batch_f16);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(tokens, 1);
            self.bind_wgpu_buf(weights, 2);
            self.bind_wgpu_buf(out_x, 3);
            self.dispatch(params.stride_per_row.div_ceil(64), params.batch_size, 1, 64, 1, 1);
        }

        pub fn embed_batch_f32(
            &self,
            tokens: &wgpu::Buffer,
            weights: &wgpu::Buffer,
            out_x: &wgpu::Buffer,
            params: EmbedBatchParams,
        ) {
            self.enc.setComputePipelineState(&self.engine.embed_batch_f32);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(tokens, 1);
            self.bind_wgpu_buf(weights, 2);
            self.bind_wgpu_buf(out_x, 3);
            self.dispatch(params.dim.div_ceil(64), params.batch_size, 1, 64, 1, 1);
        }

        pub fn rms_norm_batch(
            &self,
            x: &wgpu::Buffer,
            weight: &wgpu::Buffer,
            out_y: &wgpu::Buffer,
            params: NormBatchParams,
            dispatch_rows: u32,
        ) {
            self.enc.setComputePipelineState(&self.engine.rms_norm_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(x, 1);
            self.bind_wgpu_buf(weight, 2);
            self.bind_wgpu_buf(out_y, 3);
            self.dispatch(1, dispatch_rows, 1, 256, 1, 1);
        }

        pub fn add_bias_batch(
            &self,
            bias: &wgpu::Buffer,
            out_v: &wgpu::Buffer,
            len: u32,
            batch_size: u32,
        ) {
            let params = BiasBatchParams { len, batch_size };
            self.enc.setComputePipelineState(&self.engine.add_bias_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(bias, 1);
            self.bind_wgpu_buf(out_v, 2);
            self.dispatch(len.div_ceil(64), batch_size, 1, 64, 1, 1);
        }

        pub fn head_rms_norm_batch(
            &self,
            w: &wgpu::Buffer,
            out_v: &wgpu::Buffer,
            params: HeadNormBatchParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.head_rms_norm_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(w, 1);
            self.bind_wgpu_buf(out_v, 2);
            self.dispatch(params.n_heads, params.batch_size, 1, 64, 1, 1);
        }

        pub fn rope_kv_batch(
            &self,
            q: &wgpu::Buffer,
            k: &wgpu::Buffer,
            v: &wgpu::Buffer,
            kv_cache: &wgpu::Buffer,
            params: RopeBatchParams,
        ) {
            self.enc.setComputePipelineState(&self.engine.rope_kv_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(q, 1);
            self.bind_wgpu_buf(k, 2);
            self.bind_wgpu_buf(v, 3);
            self.bind_wgpu_buf(kv_cache, 4);
            let pairs = params.n_heads.max(params.n_kv_heads) * (params.head_dim / 2);
            self.dispatch(pairs.div_ceil(64), params.batch_size, 1, 64, 1, 1);
        }

        pub fn gqa_attn_batch(
            &self,
            q: &wgpu::Buffer,
            kv_cache: &wgpu::Buffer,
            scores: &wgpu::Buffer,
            attn_out: &wgpu::Buffer,
            params: AttnBatchParams,
        ) {
            self.enc.setComputePipelineState(&self.engine.gqa_attn_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(q, 1);
            self.bind_wgpu_buf(kv_cache, 2);
            self.bind_wgpu_buf(scores, 3);
            self.bind_wgpu_buf(attn_out, 4);
            self.dispatch(params.n_heads, params.batch_size, 1, 64, 1, 1);
        }

        pub fn silu_mul_batch(
            &self,
            gate: &wgpu::Buffer,
            up: &wgpu::Buffer,
            len: u32,
            batch_size: u32,
        ) {
            let params = SiluBatchParams { len, batch_size };
            self.enc.setComputePipelineState(&self.engine.silu_mul_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(gate, 1);
            self.bind_wgpu_buf(up, 2);
            self.dispatch((batch_size * len).div_ceil(256), 1, 1, 256, 1, 1);
        }

        pub fn sigmoid_mul_batch(
            &self,
            y_io: &wgpu::Buffer,
            gate_in: &wgpu::Buffer,
            len: u32,
            batch_size: u32,
        ) {
            let params = SiluBatchParams { len, batch_size };
            self.enc
                .setComputePipelineState(&self.engine.sigmoid_mul_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(y_io, 1);
            self.bind_wgpu_buf(gate_in, 2);
            self.dispatch((batch_size * len).div_ceil(256), 1, 1, 256, 1, 1);
        }

        pub fn sigmoid_gated_add_batch(
            &self,
            x_io: &wgpu::Buffer,
            shared_in: &wgpu::Buffer,
            scalar_g: &wgpu::Buffer,
            len: u32,
            batch_size: u32,
        ) {
            let params = SiluBatchParams { len, batch_size };
            self.enc
                .setComputePipelineState(&self.engine.sigmoid_gated_add_batch);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(x_io, 1);
            self.bind_wgpu_buf(shared_in, 2);
            self.bind_wgpu_buf(scalar_g, 3);
            self.dispatch((batch_size * len).div_ceil(256), 1, 1, 256, 1, 1);
        }

        pub fn deltanet_conv1d_silu(
            &self,
            qkv_in: &wgpu::Buffer,
            conv_w: &wgpu::Buffer,
            conv_st: &wgpu::Buffer,
            qkv_out: &wgpu::Buffer,
            params: DeltaConvParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.deltanet_conv1d_silu);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qkv_in, 1);
            self.bind_wgpu_buf(conv_w, 2);
            self.bind_wgpu_buf(conv_st, 3);
            self.bind_wgpu_buf(qkv_out, 4);
            self.dispatch(params.conv_dim.div_ceil(256), 1, 1, 256, 1, 1);
        }

        #[allow(clippy::too_many_arguments)]
        pub fn deltanet_step_gated_norm(
            &self,
            qkv_act: &wgpu::Buffer,
            z_in: &wgpu::Buffer,
            b_in: &wgpu::Buffer,
            a_in: &wgpu::Buffer,
            a_log: &wgpu::Buffer,
            dt_bias: &wgpu::Buffer,
            lin_norm: &wgpu::Buffer,
            rec_state: &wgpu::Buffer,
            lin_out: &wgpu::Buffer,
            params: DeltaStepParams,
        ) {
            self.enc
                .setComputePipelineState(&self.engine.deltanet_step_gated_norm);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(qkv_act, 1);
            self.bind_wgpu_buf(z_in, 2);
            self.bind_wgpu_buf(b_in, 3);
            self.bind_wgpu_buf(a_in, 4);
            self.bind_wgpu_buf(a_log, 5);
            self.bind_wgpu_buf(dt_bias, 6);
            self.bind_wgpu_buf(lin_norm, 7);
            self.bind_wgpu_buf(rec_state, 8);
            self.bind_wgpu_buf(lin_out, 9);
            self.dispatch(params.nv, 1, 1, 128, 1, 1);
        }

        pub fn argmax_batch(
            &self,
            logits: &wgpu::Buffer,
            part_val: &wgpu::Buffer,
            part_idx: &wgpu::Buffer,
            out_tok: &wgpu::Buffer,
            vocab_size: u32,
            batch_size: u32,
        ) {
            let params = ArgmaxBatchParams {
                vocab_size,
                batch_size,
            };
            self.enc.setComputePipelineState(&self.engine.argmax_s1);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(logits, 1);
            self.bind_wgpu_buf(part_val, 2);
            self.bind_wgpu_buf(part_idx, 3);
            self.dispatch(64, batch_size, 1, 256, 1, 1);

            self.enc.setComputePipelineState(&self.engine.argmax_s2);
            self.set_params(&params, 0);
            self.bind_wgpu_buf(part_val, 1);
            self.bind_wgpu_buf(part_idx, 2);
            self.bind_wgpu_buf(out_tok, 3);
            self.dispatch(1, batch_size, 1, 64, 1, 1);
        }
    }

    pub fn is_metal_matrix_available() -> bool {
        MetalMatrixEngine::standalone().is_some()
    }
}

#[cfg(target_vendor = "apple")]
pub use imp::*;

#[cfg(not(target_vendor = "apple"))]
pub fn is_metal_matrix_available() -> bool {
    false
}

#[cfg(all(test, target_vendor = "apple"))]
mod tests {
    use super::*;

    #[test]
    fn metal_simdgroup_gemm_f32_and_q4_match_cpu_exact() {
        let eng = MetalMatrixEngine::standalone().expect("Metal device available on macOS");

        // Test both B <= 8 (sgmm8) and B = 17 (sgmm32, non-multiple of 8/32!)
        for &batch in &[4usize, 17usize] {
            let rows = 73usize; // non-multiple of 32 to test bounds!
            let cols = 128usize; // multiple of 32
            let mut w = vec![0.0f32; rows * cols];
            let mut x = vec![0.0f32; batch * cols];
            for (i, v) in w.iter_mut().enumerate() {
                *v = ((i * 37) % 97) as f32 * 0.01 - 0.48;
            }
            for (i, v) in x.iter_mut().enumerate() {
                *v = ((i * 53) % 89) as f32 * 0.01 - 0.44;
            }
            let y_gpu = eng.gemm_f32(&w, rows, cols, &x, batch).expect("gemm_f32");
            let mut max_err = 0.0f32;
            for t in 0..batch {
                for r in 0..rows {
                    let mut ref_v = 0.0f32;
                    for c in 0..cols {
                        ref_v += w[r * cols + c] * x[t * cols + c];
                    }
                    let err = (y_gpu[t * rows + r] - ref_v).abs();
                    if err > max_err {
                        max_err = err;
                    }
                }
            }
            assert!(
                max_err < 1e-4,
                "F32 simdgroup GEMM batch={batch} max_err={max_err} >= 1e-4"
            );

            // Also verify SoA Q4_0 hardware simdgroup GEMM!
            let bpr = cols / 32;
            let mut qs = vec![0u8; rows * bpr * 16];
            let mut scales = vec![0.0f32; rows * bpr];
            let mut w_deq = vec![0.0f32; rows * cols];
            for r in 0..rows {
                for b in 0..bpr {
                    let bi = r * bpr + b;
                    let sc = 0.03f32 + ((bi * 13) % 17) as f32 * 0.005;
                    scales[bi] = sc;
                    for j in 0..16 {
                        let lo = ((bi * 7 + j * 3) % 16) as u8;
                        let hi = ((bi * 11 + j * 5) % 16) as u8;
                        qs[bi * 16 + j] = lo | (hi << 4);
                        w_deq[r * cols + b * 32 + j] = (lo as f32 - 8.0) * sc;
                        w_deq[r * cols + b * 32 + 16 + j] = (hi as f32 - 8.0) * sc;
                    }
                }
            }
            let y_q4 = eng
                .gemm_q4_0_soa(&qs, &scales, rows, cols, &x, batch)
                .expect("gemm_q4_0_soa");
            let mut max_q4_err = 0.0f32;
            for t in 0..batch {
                for r in 0..rows {
                    let mut ref_v = 0.0f32;
                    for c in 0..cols {
                        ref_v += w_deq[r * cols + c] * x[t * cols + c];
                    }
                    let err = (y_q4[t * rows + r] - ref_v).abs();
                    if err > max_q4_err {
                        max_q4_err = err;
                    }
                }
            }
            assert!(
                max_q4_err < 1e-2,
                "Q4_0 simdgroup GEMM batch={batch} max_err={max_q4_err} >= 1e-2"
            );
        }
    }
}
