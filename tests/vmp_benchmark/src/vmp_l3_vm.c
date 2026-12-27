#include "vmp_bench.h"
#include "vmp_crypto_priv.h"
#include "generated_vmp_assets.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/syscall.h>
#endif

#ifndef MAP_ANONYMOUS
#define MAP_ANONYMOUS MAP_ANON
#endif

/* L3: Taobao SG 6.8 + Google DroidGuard style Register VM:
 *  - 16-byte-aligned bytecode decrypted at runtime via AES-128-CTR into an anonymous mmap heap buffer
 *  - 256-entry opcode -> handler_id permutation table refreshed per invocation (DroidGuard style)
 *  - Unified `vmp_op_prologue` entry handler (Taobao op588 analogue)
 *  - Prologue integrity CRC32 self-check: if inline-patched, DOES NOT CRASH — silently mixes a
 *    poison mask into the VM signature so naive inline-hook attacks produce fake signatures!
 *  - Direct `svc #0` /proc/self/status TracerPid check (Linux/Android)
 *  - Optional short-lived worker-thread execution (`vmp_l3_sign_threaded`)
 */

typedef struct __attribute__((packed)) {
    uint16_t op;
    uint8_t  dst;
    uint8_t  src1;
    uint8_t  src2;
    uint8_t  aux;
    uint16_t pad;
    uint64_t imm;
} vmp_insn_t;

enum {
    H_NOP       = 0x00,
    H_PROLOGUE  = 0x01,
    H_MOVI      = 0x02,
    H_MOV       = 0x03,
    H_ADD       = 0x04,
    H_SUB       = 0x05,
    H_XOR       = 0x06,
    H_AND       = 0x07,
    H_MUL       = 0x08,
    H_ROL64     = 0x09,
    H_ROR64     = 0x0A,
    H_LOAD8     = 0x0B,
    H_STORE8    = 0x0C,
    H_LOAD64    = 0x0D,
    H_STORE64   = 0x0E,
    H_JMP       = 0x0F,
    H_JLT       = 0x10,
    H_JNE       = 0x11,
    H_HOST_CALL = 0x12,
    H_RET       = 0x13,
    H_MAX       = 0x14
};

typedef struct {
    uint64_t vr[32];        /* Virtual registers VR[0..31] */
    uint8_t  op_perm[256];  /* Dynamic opcode -> logical handler_id map (shuffled each call) */
    vmp_insn_t *code;       /* Anonymous heap-mapped decrypted & remapped bytecode */
    size_t insn_count;
    vmp_aes128_ctx_t mix_aes; /* In-memory FIPS 44-word AES-128 schedule (discoverable via vkeyring!) */
    uint64_t perm_seed;
} vmp_l3_state_t;

static volatile uint32_t g_prologue_expected_crc = 0;
static volatile uint32_t g_last_tamper_bits = 0;
static volatile uint64_t g_call_seq = 1;

static uint32_t crc32_bytes(const uint8_t *p, size_t n) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

/* Unified VM prologue handler (analogous to Taobao SG op588 @ 0x185f9c).
 * Placed as a dedicated noinline function so root eBPF uprobe can attach cleanly with zero code patch,
 * while inline-patching its entry triggers the prologue CRC32 tamper poison!
 */
VMP_NOINLINE void vmp_l3_op_prologue(vmp_l3_state_t *st, const vmp_insn_t *pc_ptr) {
    (void)pc_ptr;
    for (int i = 0; i < 8; i++) st->vr[24 + i] = st->vr[i];
}

VMP_NOINLINE void vmp_l3_host_bridge(vmp_l3_state_t *st, uint8_t helper_id) {
    if (helper_id == 1) {
        const uint8_t *in_ptr = (const uint8_t *)(uintptr_t)st->vr[0];
        size_t in_len = (size_t)st->vr[1];
        uint8_t *out_ptr = (uint8_t *)(uintptr_t)st->vr[2];
        vmp_sha256_std(in_ptr, in_len, out_ptr);
    } else if (helper_id == 2) {
        uint8_t *buf = (uint8_t *)(uintptr_t)st->vr[0];
        uint8_t tmp0[16], tmp1[16];
        vmp_aes128_encrypt_block(&st->mix_aes, buf, tmp0);
        vmp_aes128_encrypt_block(&st->mix_aes, buf + 16, tmp1);
        memcpy(buf, tmp0, 16);
        memcpy(buf + 16, tmp1, 16);
    }
}

/* Direct svc #0 read of /proc/self/status on Linux ARM64 (models DroidGuard's syscall trampoline). */
static int check_tracer_pid_direct(void) {
#if defined(__linux__) && defined(__aarch64__)
    static const char path[] = "/proc/self/status";
    long fd = -1;
    register long x0 __asm__("x0") = AT_FDCWD;
    register long x1 __asm__("x1") = (long)(uintptr_t)path;
    register long x2 __asm__("x2") = O_RDONLY;
    register long x3 __asm__("x3") = 0;
    register long x8 __asm__("x8") = __NR_openat;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    fd = x0;
    if (fd < 0) return 0;

    char buf[1024];
    long n = 0;
    {
        register long r0 __asm__("x0") = fd;
        register long r1 __asm__("x1") = (long)(uintptr_t)buf;
        register long r2 __asm__("x2") = (long)(sizeof(buf) - 1);
        register long r8 __asm__("x8") = __NR_read;
        __asm__ volatile("svc #0" : "+r"(r0) : "r"(r1), "r"(r2), "r"(r8) : "memory");
        n = r0;
    }
    {
        register long c0 __asm__("x0") = fd;
        register long c8 __asm__("x8") = __NR_close;
        __asm__ volatile("svc #0" : "+r"(c0) : "r"(c8) : "memory");
    }
    if (n <= 0) return 0;
    buf[n] = '\0';
    const char *p = strstr(buf, "TracerPid:");
    if (!p) return 0;
    p += 10;
    while (*p == ' ' || *p == '\t') p++;
    return atoi(p) != 0;
#else
    return 0;
#endif
}

static uint32_t check_tamper(void) {
    uint32_t bits = 0;
#if defined(__has_feature) && __has_feature(ptrauth_calls)
    const uint8_t *prol = (const uint8_t *)(uintptr_t)__builtin_ptrauth_strip((void *)&vmp_l3_op_prologue, 0);
#else
    const uint8_t *prol = (const uint8_t *)(uintptr_t)&vmp_l3_op_prologue;
#endif
    uint32_t cur = crc32_bytes(prol, 16);
    if (g_prologue_expected_crc == 0) {
        g_prologue_expected_crc = cur;
    } else if (cur != g_prologue_expected_crc) {
        bits |= 1u; /* inline hook modified prologue bytes! */
    }
    if (check_tracer_pid_direct()) {
        bits |= 2u; /* ptrace attached! */
    }
    g_last_tamper_bits = bits;
    return bits;
}

/* Decrypt AES-128-CTR bytecode blob into anonymous mmap heap and apply dynamic opcode permutation. */
static vmp_insn_t *load_and_permute_bytecode(vmp_l3_state_t *st, uint64_t seed) {
    size_t blob_len = sizeof(VMP_L3_BYTECODE_BLOB);
    if (blob_len < 4 + VMP_L3_INSN_COUNT * sizeof(vmp_insn_t)) return NULL;

    uint32_t salt = (uint32_t)VMP_L3_BYTECODE_BLOB[0]
                  | ((uint32_t)VMP_L3_BYTECODE_BLOB[1] << 8)
                  | ((uint32_t)VMP_L3_BYTECODE_BLOB[2] << 16)
                  | ((uint32_t)VMP_L3_BYTECODE_BLOB[3] << 24);
    const uint8_t *ct = VMP_L3_BYTECODE_BLOB + 4;
    size_t raw_len = VMP_L3_INSN_COUNT * sizeof(vmp_insn_t);

    size_t map_sz = (raw_len + 4095u) & ~(size_t)4095u;
    void *mem = mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) return NULL;

    uint8_t stream_key[16];
    vmp_dec_str(stream_key, VMP_L3_STREAM_KEY_ENC, 16, VMP_L3_STREAM_KEY_XOR);
    vmp_aes128_ctx_t ctr_aes;
    vmp_aes128_set_encrypt_key(&ctr_aes, stream_key);

    uint8_t *dst = (uint8_t *)mem;
    for (size_t off = 0; off < raw_len; off += 16) {
        uint8_t blk[16], ks[16];
        memset(blk, 0, sizeof(blk));
        uint32_t ctr = (uint32_t)(off >> 4);
        blk[0] = (uint8_t)(salt & 0xffu);
        blk[1] = (uint8_t)((salt >> 8) & 0xffu);
        blk[2] = (uint8_t)((salt >> 16) & 0xffu);
        blk[3] = (uint8_t)((salt >> 24) & 0xffu);
        blk[4] = (uint8_t)(ctr & 0xffu);
        blk[5] = (uint8_t)((ctr >> 8) & 0xffu);
        blk[6] = (uint8_t)((ctr >> 16) & 0xffu);
        blk[7] = (uint8_t)((ctr >> 24) & 0xffu);
        vmp_aes128_encrypt_block(&ctr_aes, blk, ks);
        size_t chunk = (raw_len - off < 16) ? (raw_len - off) : 16;
        for (size_t i = 0; i < chunk; i++) dst[off + i] = (uint8_t)(ct[off + i] ^ ks[i]);
    }
    memset(stream_key, 0, sizeof(stream_key));
    memset(&ctr_aes, 0, sizeof(ctr_aes));

    /* Build fresh 256-entry permutation of opcodes (Fisher-Yates seeded per invocation) */
    uint8_t fwd[256];
    for (int i = 0; i < 256; i++) fwd[i] = (uint8_t)i;
    uint64_t rng = seed ^ 0x9e3779b97f4a7c15ULL;
    for (int i = 255; i > 0; i--) {
        rng ^= rng >> 12; rng ^= rng << 25; rng ^= rng >> 27;
        uint32_t j = (uint32_t)((rng * 0x2545F4914F6CDD1DULL) % (uint64_t)(i + 1));
        uint8_t t = fwd[i]; fwd[i] = fwd[j]; fwd[j] = t;
    }
    for (int logical = 0; logical < 256; logical++) {
        st->op_perm[fwd[logical]] = (uint8_t)logical;
    }
    /* Rewrite in-heap bytecode opcodes to permuted wire opcodes */
    vmp_insn_t *insns = (vmp_insn_t *)mem;
    for (size_t i = 0; i < VMP_L3_INSN_COUNT; i++) {
        uint8_t logical = (uint8_t)(insns[i].op & 0xffu);
        insns[i].op = fwd[logical];
    }
    st->code = insns;
    st->insn_count = VMP_L3_INSN_COUNT;
    st->perm_seed = seed;
    return insns;
}

VMP_NOINLINE static int vmp_l3_exec(vmp_l3_state_t *st) {
    /* Computed-goto indirect dispatch table (creates realistic indirect `br xN` VMP dispatcher). */
    static const void *const dispatch_tbl[H_MAX] = {
        [H_NOP]       = &&L_NOP,
        [H_PROLOGUE]  = &&L_PROLOGUE,
        [H_MOVI]      = &&L_MOVI,
        [H_MOV]       = &&L_MOV,
        [H_ADD]       = &&L_ADD,
        [H_SUB]       = &&L_SUB,
        [H_XOR]       = &&L_XOR,
        [H_AND]       = &&L_AND,
        [H_MUL]       = &&L_MUL,
        [H_ROL64]     = &&L_ROL64,
        [H_ROR64]     = &&L_ROR64,
        [H_LOAD8]     = &&L_LOAD8,
        [H_STORE8]    = &&L_STORE8,
        [H_LOAD64]    = &&L_LOAD64,
        [H_STORE64]   = &&L_STORE64,
        [H_JMP]       = &&L_JMP,
        [H_JLT]       = &&L_JLT,
        [H_JNE]       = &&L_JNE,
        [H_HOST_CALL] = &&L_HOST_CALL,
        [H_RET]       = &&L_RET,
    };

    vmp_insn_t *pc = st->code;
    vmp_insn_t *end = st->code + st->insn_count;
    uint64_t *vr = st->vr;
    const uint8_t *perm = st->op_perm;
    vmp_insn_t cur;

    #define DISPATCH_NEXT() do { \
        if (pc < st->code || pc >= end) return -10; \
        cur = *pc++; \
        uint8_t h = perm[cur.op & 0xffu]; \
        if (h >= H_MAX) return -11; \
        goto *dispatch_tbl[h]; \
    } while (0)

    DISPATCH_NEXT();

L_NOP:
    DISPATCH_NEXT();
L_PROLOGUE:
    vmp_l3_op_prologue(st, pc - 1);
    DISPATCH_NEXT();
L_MOVI:
    vr[cur.dst & 31] = cur.imm;
    DISPATCH_NEXT();
L_MOV:
    vr[cur.dst & 31] = vr[cur.src1 & 31];
    DISPATCH_NEXT();
L_ADD:
    vr[cur.dst & 31] = vr[cur.src1 & 31] + vr[cur.src2 & 31] + cur.imm;
    DISPATCH_NEXT();
L_SUB:
    vr[cur.dst & 31] = vr[cur.src1 & 31] - vr[cur.src2 & 31] - cur.imm;
    DISPATCH_NEXT();
L_XOR:
    vr[cur.dst & 31] = vr[cur.src1 & 31] ^ vr[cur.src2 & 31] ^ cur.imm;
    DISPATCH_NEXT();
L_AND:
    vr[cur.dst & 31] = (vr[cur.src1 & 31] & vr[cur.src2 & 31]) ^ cur.imm;
    DISPATCH_NEXT();
L_MUL:
    vr[cur.dst & 31] = vr[cur.src1 & 31] * vr[cur.src2 & 31];
    DISPATCH_NEXT();
L_ROL64:
    vr[cur.dst & 31] = vmp_rol64(vr[cur.src1 & 31], (unsigned)(cur.imm & 63u));
    DISPATCH_NEXT();
L_ROR64:
    vr[cur.dst & 31] = vmp_ror64(vr[cur.src1 & 31], (unsigned)(cur.imm & 63u));
    DISPATCH_NEXT();
L_LOAD8: {
    const uint8_t *p = (const uint8_t *)(uintptr_t)(vr[cur.src1 & 31] + vr[cur.src2 & 31] + cur.imm);
    vr[cur.dst & 31] = *p;
    DISPATCH_NEXT();
}
L_STORE8: {
    uint8_t *p = (uint8_t *)(uintptr_t)(vr[cur.dst & 31] + vr[cur.src2 & 31] + cur.imm);
    *p = (uint8_t)(vr[cur.src1 & 31] & 0xffu);
    DISPATCH_NEXT();
}
L_LOAD64: {
    uint64_t val = 0;
    const void *p = (const void *)(uintptr_t)(vr[cur.src1 & 31] + vr[cur.src2 & 31] + cur.imm);
    memcpy(&val, p, 8);
    vr[cur.dst & 31] = val;
    DISPATCH_NEXT();
}
L_STORE64: {
    uint64_t val = vr[cur.src1 & 31];
    void *p = (void *)(uintptr_t)(vr[cur.dst & 31] + vr[cur.src2 & 31] + cur.imm);
    memcpy(p, &val, 8);
    DISPATCH_NEXT();
}
L_JMP:
    pc = st->code + (size_t)cur.imm;
    DISPATCH_NEXT();
L_JLT:
    if (vr[cur.src1 & 31] < vr[cur.src2 & 31]) pc = st->code + (size_t)cur.imm;
    DISPATCH_NEXT();
L_JNE:
    if (vr[cur.src1 & 31] != vr[cur.src2 & 31]) pc = st->code + (size_t)cur.imm;
    DISPATCH_NEXT();
L_HOST_CALL:
    vmp_l3_host_bridge(st, cur.aux);
    DISPATCH_NEXT();
L_RET:
    return (int)vr[cur.dst & 31];
    #undef DISPATCH_NEXT
}

VMP_EXPORT uint32_t vmp_l3_tamper_status(void) {
    return g_last_tamper_bits;
}

VMP_EXPORT int vmp_l3_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]) {
    if (!payload || !device_id || !out32) return -1;
    if (ts_sec == 0) {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        ts_sec = (uint64_t)tv.tv_sec;
    }

    uint32_t tamper = check_tamper();
    uint64_t poison = tamper ? 0xDEADBEEFULL : 0ULL;

    size_t dev_len = strlen(device_id);
    size_t msg_len = 5 + payload_len + 1 + dev_len;
    uint8_t *msg = (uint8_t *)malloc(msg_len);
    if (!msg) return -2;
    memcpy(msg, "VMP3|", 5);
    memcpy(msg + 5, payload, payload_len);
    msg[5 + payload_len] = '|';
    memcpy(msg + 6 + payload_len, device_id, dev_len);

    vmp_l3_state_t *st = (vmp_l3_state_t *)calloc(1, sizeof(vmp_l3_state_t));
    if (!st) { free(msg); return -3; }

    uint8_t mix_key[16];
    vmp_dec_str(mix_key, VMP_L3_MIX_KEY_ENC, 16, VMP_L3_MIX_KEY_XOR);
    vmp_aes128_set_encrypt_key(&st->mix_aes, mix_key);
    memset(mix_key, 0, sizeof(mix_key));

    uint64_t seq = __sync_fetch_and_add(&g_call_seq, 1);
    uint64_t seed = (ts_sec << 16) ^ ((uint64_t)nonce << 32) ^ seq;
    if (!load_and_permute_bytecode(st, seed)) {
        free(st); free(msg); return -4;
    }

    st->vr[0] = (uint64_t)(uintptr_t)msg;
    st->vr[1] = (uint64_t)msg_len;
    st->vr[2] = ts_sec;
    st->vr[3] = (uint64_t)nonce;
    st->vr[4] = (uint64_t)(uintptr_t)out32;
    st->vr[5] = poison;

    int rc = vmp_l3_exec(st);

    size_t map_sz = (VMP_L3_INSN_COUNT * sizeof(vmp_insn_t) + 4095u) & ~(size_t)4095u;
    munmap(st->code, map_sz);
    memset(st, 0, sizeof(*st));
    free(st);
    free(msg);
    return rc;
}

typedef struct {
    const uint8_t *payload;
    size_t payload_len;
    uint64_t ts_sec;
    uint32_t nonce;
    const char *device_id;
    uint8_t *out32;
    int rc;
} l3_thread_req_t;

static void *l3_worker_main(void *arg) {
    l3_thread_req_t *r = (l3_thread_req_t *)arg;
    r->rc = vmp_l3_sign(r->payload, r->payload_len, r->ts_sec, r->nonce, r->device_id, r->out32);
    return NULL;
}

VMP_EXPORT int vmp_l3_sign_threaded(const uint8_t *payload, size_t payload_len,
                                    uint64_t ts_sec, uint32_t nonce,
                                    const char *device_id, uint8_t out32[32]) {
    l3_thread_req_t req = { payload, payload_len, ts_sec, nonce, device_id, out32, -1 };
    pthread_t th;
    if (pthread_create(&th, NULL, l3_worker_main, &req) != 0) return -5;
    pthread_join(th, NULL);
    return req.rc;
}

/* L3 Background Noise Generator (~5000 hits/s irrelevant hash/AES noise) to stress gate/filter isolation. */
static volatile int g_noise_run = 0;
static volatile uint64_t g_noise_iters = 0;
static pthread_t g_noise_thread;
static int g_noise_started = 0;

static void *l3_noise_loop(void *arg) {
    (void)arg;
    uint8_t buf[64], dig[32];
    memset(buf, 0x5a, sizeof(buf));
    while (__atomic_load_n(&g_noise_run, __ATOMIC_ACQUIRE)) {
        for (int k = 0; k < 50; k++) {
            buf[0] = (uint8_t)(buf[0] + 1);
            vmp_sha256_std(buf, sizeof(buf), dig);
            buf[1] ^= dig[0];
            __atomic_fetch_add(&g_noise_iters, 1, __ATOMIC_RELAXED);
        }
        usleep(10000); /* ~5000 SHA-256 calls/sec */
    }
    return NULL;
}

VMP_EXPORT int vmp_l3_noise_start(void) {
    if (g_noise_started) return 0;
    __atomic_store_n(&g_noise_run, 1, __ATOMIC_RELEASE);
    if (pthread_create(&g_noise_thread, NULL, l3_noise_loop, NULL) != 0) {
        __atomic_store_n(&g_noise_run, 0, __ATOMIC_RELEASE);
        return -1;
    }
    g_noise_started = 1;
    return 0;
}

VMP_EXPORT void vmp_l3_noise_stop(void) {
    if (!g_noise_started) return;
    __atomic_store_n(&g_noise_run, 0, __ATOMIC_RELEASE);
    pthread_join(g_noise_thread, NULL);
    g_noise_started = 0;
}

VMP_EXPORT uint64_t vmp_l3_noise_iters(void) {
    return __atomic_load_n(&g_noise_iters, __ATOMIC_ACQUIRE);
}
