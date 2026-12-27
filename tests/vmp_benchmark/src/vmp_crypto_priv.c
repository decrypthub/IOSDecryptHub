#include "vmp_crypto_priv.h"

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u,
};

static const uint32_t STD_SHA256_IV[8] = {
    0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
    0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u,
};

static void sha256_compress(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = vmp_be32(blk + i * 4);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = vmp_rotr32(w[i - 15], 7) ^ vmp_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = vmp_rotr32(w[i - 2], 17) ^ vmp_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = vmp_rotr32(e, 6) ^ vmp_rotr32(e, 11) ^ vmp_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K256[i] + w[i];
        uint32_t S0 = vmp_rotr32(a, 2) ^ vmp_rotr32(a, 13) ^ vmp_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
    h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

void vmp_sha256_iv(const uint8_t *data, size_t len, const uint32_t iv[8], uint8_t out[32]) {
    uint32_t h[8];
    memcpy(h, iv, sizeof(h));
    size_t off = 0;
    while (off + 64 <= len) {
        sha256_compress(h, data + off);
        off += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0) memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t total_blk = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) tail[total_blk - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha256_compress(h, tail);
    if (total_blk == 128) sha256_compress(h, tail + 64);
    for (int i = 0; i < 8; i++) vmp_put_be32(out + i * 4, h[i]);
}

void vmp_sha256_std(const uint8_t *data, size_t len, uint8_t out[32]) {
    vmp_sha256_iv(data, len, STD_SHA256_IV, out);
}

static void sha1_compress(uint32_t h[5], const uint8_t blk[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) w[i] = vmp_be32(blk + i * 4);
    for (int i = 16; i < 80; i++) w[i] = vmp_rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d); k = 0x5a827999u; }
        else if (i < 40) { f = b ^ c ^ d;            k = 0x6ed9eba1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdcu; }
        else             { f = b ^ c ^ d;            k = 0xca62c1d6u; }
        uint32_t tmp = vmp_rotl32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = vmp_rotl32(b, 30); b = a; a = tmp;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void vmp_sha1_std(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u };
    size_t off = 0;
    while (off + 64 <= len) {
        sha1_compress(h, data + off);
        off += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - off;
    if (rem > 0) memcpy(tail, data + off, rem);
    tail[rem] = 0x80;
    size_t total_blk = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) tail[total_blk - 8 + i] = (uint8_t)(bits >> (56 - i * 8));
    sha1_compress(h, tail);
    if (total_blk == 128) sha1_compress(h, tail + 64);
    for (int i = 0; i < 5; i++) vmp_put_be32(out + i * 4, h[i]);
}

static const uint8_t AES_SBOX[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};
static const uint32_t AES_RCON[10] = {
    0x01000000u,0x02000000u,0x04000000u,0x08000000u,0x10000000u,
    0x20000000u,0x40000000u,0x80000000u,0x1b000000u,0x36000000u,
};
static inline uint32_t aes_subword(uint32_t w) {
    return ((uint32_t)AES_SBOX[(w >> 24) & 0xff] << 24) |
           ((uint32_t)AES_SBOX[(w >> 16) & 0xff] << 16) |
           ((uint32_t)AES_SBOX[(w >> 8) & 0xff] << 8) |
           (uint32_t)AES_SBOX[w & 0xff];
}
static inline uint8_t xtime(uint8_t a) {
    return (uint8_t)((a << 1) ^ ((a & 0x80) ? 0x1b : 0x00));
}

void vmp_aes128_set_encrypt_key(vmp_aes128_ctx_t *ctx, const uint8_t key[16]) {
    for (int i = 0; i < 4; i++) ctx->rk[i] = vmp_be32(key + i * 4);
    for (int i = 4; i < 44; i++) {
        uint32_t t = ctx->rk[i - 1];
        if ((i & 3) == 0) t = aes_subword(vmp_rotl32(t, 8)) ^ AES_RCON[i / 4 - 1];
        ctx->rk[i] = ctx->rk[i - 4] ^ t;
    }
    ctx->rounds = 10;
}

static void add_round_key(uint8_t st[16], const uint32_t rk[4]) {
    for (int c = 0; c < 4; c++) {
        uint32_t w = rk[c];
        st[c * 4 + 0] ^= (uint8_t)(w >> 24);
        st[c * 4 + 1] ^= (uint8_t)(w >> 16);
        st[c * 4 + 2] ^= (uint8_t)(w >> 8);
        st[c * 4 + 3] ^= (uint8_t)w;
    }
}

void vmp_aes128_encrypt_block(const vmp_aes128_ctx_t *ctx, const uint8_t in[16], uint8_t out[16]) {
    uint8_t st[16];
    memcpy(st, in, 16);
    add_round_key(st, ctx->rk);
    for (int r = 1; r <= 10; r++) {
        uint8_t t[16];
        static const uint8_t SR[16] = {0,5,10,15,4,9,14,3,8,13,2,7,12,1,6,11};
        for (int i = 0; i < 16; i++) t[i] = AES_SBOX[st[SR[i]]];
        if (r < 10) {
            for (int c = 0; c < 4; c++) {
                uint8_t a0 = t[c*4+0], a1 = t[c*4+1], a2 = t[c*4+2], a3 = t[c*4+3];
                uint8_t x = a0 ^ a1 ^ a2 ^ a3;
                st[c*4+0] = a0 ^ x ^ xtime(a0 ^ a1);
                st[c*4+1] = a1 ^ x ^ xtime(a1 ^ a2);
                st[c*4+2] = a2 ^ x ^ xtime(a2 ^ a3);
                st[c*4+3] = a3 ^ x ^ xtime(a3 ^ a0);
            }
        } else {
            memcpy(st, t, 16);
        }
        add_round_key(st, ctx->rk + r * 4);
    }
    memcpy(out, st, 16);
}
