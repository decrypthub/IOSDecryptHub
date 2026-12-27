#include "vmp_bench.h"
#include "vmp_crypto_priv.h"
#include "generated_vmp_assets.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

/* L2: Meituan iOS 12.71.402 style x30-relative inline jump-table dispatcher +
 * genuine 10-round white-box AES-128 (~151 KB T-table + final S-box).
 *
 * On ARM64 (both Android ELF and iOS Mach-O), `vmp_x30_dispatch` uses the `bl`
 * return address in `x30` as the base of an inline u32 offset table immediately
 * following the `bl` instruction:
 *   stp  x0, x1, [sp, #-16]!
 *   ldr  w0, [x30, w0, uxtw #2]
 *   add  x30, x30, w0, uxtw
 *   ldp  x0, x1, [sp], #16
 *   ret
 *
 * Naive QBDI instrumentation rewrites `x30` to a JIT code-cache address and crashes
 * when dereferencing the inline table; naive static decompilers (and xdec) emit a
 * bogus `udf` stub.
 */

static const uint8_t L2_SR[16] = {0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11};
static const uint8_t L2_MASK8[8] = {0xd9, 0x37, 0x55, 0xb3, 0xb5, 0x6d, 0x7a, 0x66};

typedef struct {
    const uint8_t *payload;
    size_t payload_len;
    uint64_t ts_sec;
    uint32_t nonce;
    const char *device_id;
    uint8_t *out32;
    uint8_t sc[20];
    uint8_t t1[16];
    int status;
} l2_ctx_t;

VMP_NOINLINE static void l2_step_hash(l2_ctx_t *c) {
    uint8_t dom[sizeof(VMP_L2_DOMAIN_ENC)];
    vmp_dec_str(dom, VMP_L2_DOMAIN_ENC, sizeof(dom), VMP_L1_STR_KEY);
    char mid[96];
    int mn = snprintf(mid, sizeof(mid), ":%llu:%08x:", (unsigned long long)c->ts_sec, (unsigned)c->nonce);
    size_t dlen = strlen(c->device_id);
    size_t total = sizeof(dom) + 1 + c->payload_len + (size_t)mn + dlen;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) { c->status = -2; return; }
    size_t pos = 0;
    memcpy(buf + pos, dom, sizeof(dom)); pos += sizeof(dom);
    buf[pos++] = ':';
    memcpy(buf + pos, c->payload, c->payload_len); pos += c->payload_len;
    memcpy(buf + pos, mid, (size_t)mn); pos += (size_t)mn;
    memcpy(buf + pos, c->device_id, dlen); pos += dlen;
    vmp_sha1_std(buf, pos, c->sc);
    free(buf);
}

VMP_NOINLINE static void l2_step_wb_rounds(l2_ctx_t *c) {
    uint8_t st[16], nxt[16];
    memcpy(st, c->sc, 16);
    for (unsigned r = 0; r < 9; r++) {
        for (unsigned col = 0; col < 4; col++) {
            uint32_t val = 0;
            for (unsigned k = 0; k < 4; k++) {
                uint8_t b = st[L2_SR[col * 4 + k]];
                val ^= VMP_L2_WB_TBOX[(((r * 4u + col) * 4u + k) * 256u) + b];
            }
            nxt[col * 4 + 0] = (uint8_t)(val >> 24);
            nxt[col * 4 + 1] = (uint8_t)(val >> 16);
            nxt[col * 4 + 2] = (uint8_t)(val >> 8);
            nxt[col * 4 + 3] = (uint8_t)(val & 0xffu);
        }
        memcpy(st, nxt, 16);
    }
    for (unsigned i = 0; i < 16; i++) {
        c->t1[i] = VMP_L2_WB_FINAL_SBOX[i * 256u + st[L2_SR[i]]];
    }
}

VMP_NOINLINE static void l2_step_mix_tail(l2_ctx_t *c) {
    uint8_t s[16];
    for (unsigned i = 0; i < 16; i++) s[i] = (uint8_t)((c->sc[i] + c->t1[i]) & 0xffu);
    memcpy(c->out32, c->t1, 16);
    for (unsigned i = 0; i < 8; i++) c->out32[16 + i] = (uint8_t)(s[i] ^ L2_MASK8[i]);
    uint8_t n0 = (uint8_t)(c->nonce & 0xffu);
    uint8_t n1 = (uint8_t)((c->nonce >> 8) & 0xffu);
    for (unsigned j = 0; j < 8; j++) {
        uint8_t acc = (uint8_t)(s[j] ^ s[8 + j] ^ (uint8_t)((c->sc[16 + (j & 3u)] + j * 17u) & 0xffu));
        acc ^= ((j & 1u) == 0u) ? n0 : n1;
        c->out32[24 + j] = acc;
    }
    c->status = 32;
}

#if defined(__aarch64__)

/* Real ARM64 x30-relative inline table dispatcher (cross-platform ELF + Mach-O asm). */
#if defined(__APPLE__)
#define ASM_SYM(name) "_" #name
#else
#define ASM_SYM(name) #name
#endif
#if defined(__arm64e__) || (defined(__has_feature) && __has_feature(ptrauth_calls))
#define ASM_BLR_FN "blraaz"
#else
#define ASM_BLR_FN "blr"
#endif

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl " ASM_SYM(vmp_x30_dispatch) "\n"
    ASM_SYM(vmp_x30_dispatch) ":\n"
    "  stp x0, x1, [sp, #-16]!\n"
    "  ldr w0, [x30, w0, uxtw #2]\n"
    "  add x30, x30, w0, uxtw\n"
    "  ldp x0, x1, [sp], #16\n"
    "  ret\n"
);

typedef void (*l2_step_fn)(l2_ctx_t *);

/* Pure ARM64 x30 inline-table VM loop (zero compiler register-allocator hazard on Android/iOS).
 * ABI: x0 = l2_ctx_t *ctx, x1 = const l2_step_fn *fns -> returns w0 = ctx->status.
 */
extern int vmp_l2_x30_vm_asm(l2_ctx_t *ctx, const l2_step_fn *fns, size_t status_off);

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".globl " ASM_SYM(vmp_l2_x30_vm_asm) "\n"
    ASM_SYM(vmp_l2_x30_vm_asm) ":\n"
    "  stp x19, x20, [sp, #-48]!\n"
    "  stp x21, x22, [sp, #16]\n"
    "  stp x29, x30, [sp, #32]\n"
    "  mov x19, x0\n"                    /* ctx */
    "  mov x20, x1\n"                    /* fns */
    "  mov x21, x2\n"                    /* offsetof(l2_ctx_t, status) */
    "  mov x0, #0\n"                     /* initial state = 0 */
    "1:\n"
    "  bl " ASM_SYM(vmp_x30_dispatch) "\n"
    "2:\n"                               /* table base = instruction immediately after bl */
    "  .word 3f - 2b\n"                  /* state 0: hash */
    "  .word 4f - 2b\n"                  /* state 1: white-box AES */
    "  .word 5f - 2b\n"                  /* state 2: mix tail */
    "  .word 6f - 2b\n"                  /* state 3: exit */
    "3:\n"                               /* state 0 handler */
    "  mov x0, x19\n"
    "  ldr x8, [x20, #0]\n"
    "  " ASM_BLR_FN " x8\n"
    "  mov x0, #1\n"
    "  b 1b\n"
    "4:\n"                               /* state 1 handler */
    "  mov x0, x19\n"
    "  ldr x8, [x20, #8]\n"
    "  " ASM_BLR_FN " x8\n"
    "  mov x0, #2\n"
    "  b 1b\n"
    "5:\n"                               /* state 2 handler */
    "  mov x0, x19\n"
    "  ldr x8, [x20, #16]\n"
    "  " ASM_BLR_FN " x8\n"
    "  mov x0, #3\n"
    "  b 1b\n"
    "6:\n"                               /* state 3 exit */
    "  ldr w0, [x19, x21]\n"
    "  ldp x29, x30, [sp, #32]\n"
    "  ldp x21, x22, [sp, #16]\n"
    "  ldp x19, x20, [sp], #48\n"
    "  ret\n"
);

VMP_NOINLINE static int l2_run_x30_vm(l2_ctx_t *ctx, const l2_step_fn *fns) {
    return vmp_l2_x30_vm_asm(ctx, fns, __builtin_offsetof(l2_ctx_t, status));
}

#else

typedef void (*l2_step_fn)(l2_ctx_t *);
static int l2_run_x30_vm(l2_ctx_t *ctx, const l2_step_fn *fns) {
    fns[0](ctx);
    fns[1](ctx);
    fns[2](ctx);
    return ctx->status;
}

#endif

VMP_EXPORT int vmp_l2_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]) {
    if (!payload || !device_id || !out32) return -1;
    if (ts_sec == 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        ts_sec = (uint64_t)tv.tv_sec;
    }
    l2_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.payload = payload;
    ctx.payload_len = payload_len;
    ctx.ts_sec = ts_sec;
    ctx.nonce = nonce;
    ctx.device_id = device_id;
    ctx.out32 = out32;
    ctx.status = -1;
    static const l2_step_fn fns[3] = { l2_step_hash, l2_step_wb_rounds, l2_step_mix_tail };
    return l2_run_x30_vm(&ctx, fns);
}

/* L2 Extension: Multi-program shared interpreter (models Meituan single-interpreter 33-program architecture)
 * so PC binary analyzer's `cluster_interpreter_calls()` can cluster distinct `(prog, len, meta)` callsites. */
typedef struct {
    uint32_t tag;
    uint32_t salt;
} l2_prog_meta_t;

static const uint8_t L2_PROG_A_BC[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
static const uint8_t L2_PROG_B_BC[12] = { 0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28, 0x19, 0x0a, 0xbc, 0xde };
static const uint8_t L2_PROG_C_BC[16] = { 0xa5, 0x5a, 0xc3, 0x3c, 0x69, 0x96, 0xf0, 0x0f, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf1 };
static const l2_prog_meta_t L2_META_A = { 0xA001u, 0x13579BDFu };
static const l2_prog_meta_t L2_META_B = { 0xB002u, 0x2468ACE0u };
static const l2_prog_meta_t L2_META_C = { 0xC003u, 0xCAFEBABEu };

VMP_EXPORT uint32_t vmp_l2_multiprog_interp(const uint8_t *prog, size_t len, const l2_prog_meta_t *meta, uint32_t seed) {
    uint32_t acc = seed ^ meta->tag ^ meta->salt;
    for (size_t i = 0; i < len; i++) {
        uint8_t op = prog[i];
        acc = ((acc << 5) | (acc >> 27)) ^ ((uint32_t)op * 0x9e3779b1u);
        acc += meta->salt >> (i & 7u);
    }
    return acc;
}

VMP_EXPORT uint32_t vmp_l2_prog_a(uint32_t seed) {
    return vmp_l2_multiprog_interp(L2_PROG_A_BC, sizeof(L2_PROG_A_BC), &L2_META_A, seed);
}
VMP_EXPORT uint32_t vmp_l2_prog_b(uint32_t seed) {
    return vmp_l2_multiprog_interp(L2_PROG_B_BC, sizeof(L2_PROG_B_BC), &L2_META_B, seed);
}
VMP_EXPORT uint32_t vmp_l2_prog_c(uint32_t seed) {
    return vmp_l2_multiprog_interp(L2_PROG_C_BC, sizeof(L2_PROG_C_BC), &L2_META_C, seed);
}

/* L2 Extension: Real ARMv8 Crypto Extension (`aese` + `aesmc`) + NEON vector mix
 * so binary analyzer detects `armv8CryptoPages` and trace analyzer validates `--track-simd`. */
VMP_EXPORT void vmp_l2_armv8_mix(uint8_t state16[16], const uint8_t rkey16[16]) {
    if (!state16 || !rkey16) return;
#if defined(__aarch64__)
    __asm__ volatile(
        ".arch armv8-a+crypto\n"
        "ld1 {v0.16b}, [%0]\n"
        "ld1 {v1.16b}, [%1]\n"
        "aese v0.16b, v1.16b\n"
        "aesmc v0.16b, v0.16b\n"
        "eor v0.16b, v0.16b, v1.16b\n"
        "st1 {v0.16b}, [%0]\n"
        :
        : "r"(state16), "r"(rkey16)
        : "v0", "v1", "memory"
    );
#else
    for (int i = 0; i < 16; i++) state16[i] ^= rkey16[i];
#endif
}
