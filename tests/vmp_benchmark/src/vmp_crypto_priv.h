#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Minimal self-contained SHA-1, SHA-256 (customizable IV), and AES-128-ECB (FIPS 44-word schedule)
 * so the benchmark has zero external OpenSSL/CommonCrypto link dependencies on Android or iOS,
 * and exposes realistic in-memory 44-word AES-128 key schedules for `vkeyring` / crypto scanners.
 */

static inline uint32_t vmp_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}
static inline uint32_t vmp_rotl32(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32u - n));
}
static inline uint64_t vmp_rol64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? ((x << n) | (x >> (64u - n))) : x;
}
static inline uint64_t vmp_ror64(uint64_t x, unsigned n) {
    n &= 63u;
    return n ? ((x >> n) | (x << (64u - n))) : x;
}
static inline uint32_t vmp_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void vmp_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void vmp_dec_str(uint8_t *dst, const uint8_t *src, size_t n, uint8_t key) {
    for (size_t i = 0; i < n; i++) {
        dst[i] = (uint8_t)(src[i] ^ (uint8_t)((key + 3u * i) & 0xffu));
    }
}

void vmp_sha256_iv(const uint8_t *data, size_t len, const uint32_t iv[8], uint8_t out[32]);
void vmp_sha256_std(const uint8_t *data, size_t len, uint8_t out[32]);
void vmp_sha1_std(const uint8_t *data, size_t len, uint8_t out[20]);

typedef struct {
    uint32_t rk[44]; /* Standard FIPS-197 44-word big-endian AES-128 key schedule */
    uint32_t rounds;
} vmp_aes128_ctx_t;

void vmp_aes128_set_encrypt_key(vmp_aes128_ctx_t *ctx, const uint8_t key[16]);
void vmp_aes128_encrypt_block(const vmp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]);
