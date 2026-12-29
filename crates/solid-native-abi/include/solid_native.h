/*
 * Solid Native Plugin C ABI v1 (solid_native.h)
 *
 * Allows C, C++, Swift/Metal, CUDA, Zig, or Rust shared libraries
 * (.dylib / .so / .dll) to expose WIT host interfaces and CLI commands
 * to sandboxed .solid WebAssembly components.
 */

#ifndef SOLID_NATIVE_H
#define SOLID_NATIVE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SOLID_NATIVE_ABI_VERSION 1u

/* Status codes */
#define SOLID_OK                0
#define SOLID_ERR_TRAP          1
#define SOLID_ERR_OUT_OF_FUEL   2
#define SOLID_ERR_UNKNOWN_FUNC  3
#define SOLID_ERR_INVALID_ARGS  4
#define SOLID_ERR_DENIED        5
#define SOLID_ERR_INIT          6
#define SOLID_ERR_NOT_FOUND     7

/* Log levels */
#define SOLID_LOG_TRACE 0u
#define SOLID_LOG_DEBUG 1u
#define SOLID_LOG_INFO  2u
#define SOLID_LOG_WARN  3u
#define SOLID_LOG_ERROR 4u

/* Canonical binary SolidValue wire tags */
#define SOLID_TAG_BOOL    0x01u
#define SOLID_TAG_S8      0x02u
#define SOLID_TAG_U8      0x03u
#define SOLID_TAG_S16     0x04u
#define SOLID_TAG_U16     0x05u
#define SOLID_TAG_S32     0x06u
#define SOLID_TAG_U32     0x07u
#define SOLID_TAG_S64     0x08u
#define SOLID_TAG_U64     0x09u
#define SOLID_TAG_F32     0x0Au
#define SOLID_TAG_F64     0x0Bu
#define SOLID_TAG_CHAR    0x0Cu
#define SOLID_TAG_STRING  0x0Du
#define SOLID_TAG_BYTES   0x0Eu
#define SOLID_TAG_LIST    0x0Fu
#define SOLID_TAG_RECORD  0x10u
#define SOLID_TAG_TUPLE   0x11u
#define SOLID_TAG_VARIANT 0x12u
#define SOLID_TAG_ENUM    0x13u
#define SOLID_TAG_OPTION  0x14u
#define SOLID_TAG_RESULT  0x15u
#define SOLID_TAG_FLAGS   0x16u

typedef void (*solid_buf_free_fn)(uint8_t *ptr, size_t len, size_t cap);

typedef struct SolidOwnedBuf {
    uint8_t *ptr;
    size_t len;
    size_t cap;
    solid_buf_free_fn free_fn;
} SolidOwnedBuf;

typedef int32_t (*solid_debit_fuel_fn)(void *host_ctx, uint64_t worker_id, uint64_t fuel);
typedef void (*solid_log_fn)(void *host_ctx, uint8_t level, const uint8_t *msg_ptr, size_t msg_len);
typedef int32_t (*solid_get_registered_asset_fn)(
    void *host_ctx,
    const uint8_t *asset_id_ptr,
    size_t asset_id_len,
    SolidOwnedBuf *out_buf,
    uint8_t *out_sha256_32bytes
);

typedef struct SolidHostApiV1 {
    uint32_t abi_version;
    void *host_ctx;
    solid_debit_fuel_fn debit_fuel;
    solid_log_fn log;
    solid_get_registered_asset_fn get_registered_asset;
} SolidHostApiV1;

/*
 * Required exported symbols for every Solid Native Plugin:
 *
 *   uint32_t solid_native_abi_version(void);
 *   SolidOwnedBuf solid_native_manifest(void);
 *   void *solid_native_init(const SolidHostApiV1 *host_api,
 *                           const uint8_t *cfg_ptr, size_t cfg_len,
 *                           SolidOwnedBuf *out_err);
 *   int32_t solid_native_invoke(void *ctx, uint64_t worker_id,
 *                               const uint8_t *iface_ptr, size_t iface_len,
 *                               const uint8_t *func_ptr, size_t func_len,
 *                               const uint8_t *args_ptr, size_t args_len,
 *                               SolidOwnedBuf *out_res,
 *                               SolidOwnedBuf *out_err);
 *   void solid_native_worker_drop(void *ctx, uint64_t worker_id);
 *   void solid_native_shutdown(void *ctx);
 *
 * Optional exported symbols:
 *
 *   int32_t solid_native_run_main_thread(void *ctx,
 *                                        void (*on_ready)(void *),
 *                                        void *user_data,
 *                                        SolidOwnedBuf *out_err);
 *   int32_t solid_native_cli(void *ctx,
 *                            const uint8_t *args_ptr, size_t args_len,
 *                            SolidOwnedBuf *out_stdout,
 *                            SolidOwnedBuf *out_stderr);
 */

#ifdef __cplusplus
}
#endif

#endif /* SOLID_NATIVE_H */
