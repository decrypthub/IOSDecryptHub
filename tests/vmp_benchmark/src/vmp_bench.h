#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define VMP_EXPORT __attribute__((visibility("default"), noinline))
#define VMP_NOINLINE __attribute__((noinline))
#else
#define VMP_EXPORT
#define VMP_NOINLINE
#endif

/* Cross-platform VMP Benchmark Oracle API (Android ARM64 + iOS ARM64).
 * All functions write 32 bytes into `out32` and return 32 on success, <0 on error.
 * Pass ts_sec == 0 to read the wall clock via runtime-cached gettimeofday pointer.
 */
VMP_EXPORT int vmp_l1_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]);

VMP_EXPORT int vmp_l2_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]);

VMP_EXPORT int vmp_l3_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]);

/* Executes L3 on a freshly spawned short-lived worker thread (models Taobao SG 70102). */
VMP_EXPORT int vmp_l3_sign_threaded(const uint8_t *payload, size_t payload_len,
                                    uint64_t ts_sec, uint32_t nonce,
                                    const char *device_id, uint8_t out32[32]);

/* Returns runtime diagnostic bitmask (bit0=prologue_tampered, bit1=tracer_detected). */
VMP_EXPORT uint32_t vmp_l3_tamper_status(void);

/* L2 Multi-program interpreter (3 distinct programs routed through one shared dispatcher) + ARMv8 crypto mix. */
VMP_EXPORT uint32_t vmp_l2_prog_a(uint32_t seed);
VMP_EXPORT uint32_t vmp_l2_prog_b(uint32_t seed);
VMP_EXPORT uint32_t vmp_l2_prog_c(uint32_t seed);
VMP_EXPORT void vmp_l2_armv8_mix(uint8_t state16[16], const uint8_t rkey16[16]);

/* L3 background high-frequency noise thread (~5000 hits/sec) for gate/filter stress testing. */
VMP_EXPORT int vmp_l3_noise_start(void);
VMP_EXPORT void vmp_l3_noise_stop(void);
VMP_EXPORT uint64_t vmp_l3_noise_iters(void);

/* L4 Multi-hop session token + host callback (JNI/ObjC) + large payload (>128KB) chain. */
typedef int (*vmp_salt_cb_t)(void *ctx, char *buf, size_t cap);
VMP_EXPORT int vmp_l4_register_session(const uint8_t *seed, size_t seed_len, uint8_t token_out32[32]);
VMP_EXPORT int vmp_l4_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id,
                           const uint8_t session_token32[32],
                           vmp_salt_cb_t salt_cb, void *salt_ctx,
                           uint8_t out32[32]);

#ifdef __cplusplus
}
#endif
