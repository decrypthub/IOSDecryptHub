#include "vmp_bench.h"
#include "vmp_crypto_priv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void print_hex(const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
}

static int cli_salt_cb(void *ctx, char *buf, size_t cap) {
    const char *s = (const char *)ctx;
    size_t n = strlen(s);
    if (n >= cap) n = cap - 1;
    memcpy(buf, s, n);
    buf[n] = '\0';
    return (int)n;
}

int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "--daemon")) {
        int iters = (argc >= 3) ? atoi(argv[2]) : 40;
        int sleep_ms = (argc >= 4) ? atoi(argv[3]) : 100;
        static uint8_t tok[32];
        static vmp_aes128_ctx_t live_aes;
        static const uint8_t live_key[16] = {
            0x7a,0x44,0x8d,0xc9,0xe0,0x2e,0x79,0x27,
            0xcf,0xb0,0x27,0xc1,0x1f,0xb5,0x60,0x7d
        };
        vmp_aes128_set_encrypt_key(&live_aes, live_key);
        uint8_t o1[32], o2[32], o3[32], o4[32];
        const char *seed = "LIVE_E2E_SEED_2026";
        const char *salt = "LIVE_E2E_SALT_V4";
        vmp_l4_register_session((const uint8_t *)seed, strlen(seed), tok);
        printf("{\"pid\":%d,\"vmp_l1_sign\":\"0x%llx\",\"vmp_l2_sign\":\"0x%llx\",\"vmp_l3_sign\":\"0x%llx\",\"vmp_l4_sign\":\"0x%llx\",\"tokenAddr\":\"0x%llx\",\"aesCtxAddr\":\"0x%llx\",\"token\":\"",
               (int)getpid(),
               (unsigned long long)(uintptr_t)&vmp_l1_sign,
               (unsigned long long)(uintptr_t)&vmp_l2_sign,
               (unsigned long long)(uintptr_t)&vmp_l3_sign,
               (unsigned long long)(uintptr_t)&vmp_l4_sign,
               (unsigned long long)(uintptr_t)tok,
               (unsigned long long)(uintptr_t)&live_aes);
        print_hex(tok, 32);
        printf("\"}\n");
        fflush(stdout);
        for (int i = 0; i < iters; i++) {
            char msg[64];
            snprintf(msg, sizeof(msg), "live_iter_%d", i);
            vmp_l1_sign((const uint8_t *)msg, strlen(msg), 1798300000ULL + (uint64_t)i, 0x1000u + (uint32_t)i, "DEV_LIVE", o1);
            vmp_l2_sign((const uint8_t *)msg, strlen(msg), 1798300000ULL + (uint64_t)i, 0x1000u + (uint32_t)i, "DEV_LIVE", o2);
            vmp_l3_sign_threaded((const uint8_t *)msg, strlen(msg), 1798300000ULL + (uint64_t)i, 0x1000u + (uint32_t)i, "DEV_LIVE", o3);
            vmp_l4_sign((const uint8_t *)msg, strlen(msg), 1798300000ULL + (uint64_t)i, 0x1000u + (uint32_t)i, "DEV_LIVE", tok, cli_salt_cb, (void *)salt, o4);
            if (i == 0) {
                printf("{\"iter\":0,\"tamper\":%u,\"l1\":\"", vmp_l3_tamper_status());
                print_hex(o1, 32); printf("\",\"l2\":\""); print_hex(o2, 32);
                printf("\",\"l3\":\""); print_hex(o3, 32); printf("\",\"l4\":\""); print_hex(o4, 32);
                printf("\"}\n");
                fflush(stdout);
            }
            if (sleep_ms > 0) usleep((useconds_t)sleep_ms * 1000u);
        }
        return 0;
    }

    const char *payload = (argc > 1) ? argv[1] : "order_id=1000&sku=vmp_0&qty=1";
    uint64_t ts = (argc > 2) ? strtoull(argv[2], NULL, 0) : 1798300000ULL;
    uint32_t nonce = (argc > 3) ? (uint32_t)strtoul(argv[3], NULL, 0) : 0x1A2B3C4Du;
    const char *dev = (argc > 4) ? argv[4] : "DEV_BENCH_0000";
    const char *salt = (argc > 5) ? argv[5] : "DEFAULT_L4_SALT";

    uint8_t o1[32], o2[32], o3[32], o3t[32], tok[32], o4[32];
    int r1 = vmp_l1_sign((const uint8_t *)payload, strlen(payload), ts, nonce, dev, o1);
    int r2 = vmp_l2_sign((const uint8_t *)payload, strlen(payload), ts, nonce, dev, o2);
    int r3 = vmp_l3_sign((const uint8_t *)payload, strlen(payload), ts, nonce, dev, o3);
    int r3t = vmp_l3_sign_threaded((const uint8_t *)payload, strlen(payload), ts, nonce, dev, o3t);
    int rt = vmp_l4_register_session((const uint8_t *)"BENCH_SEED", 10, tok);
    int r4 = vmp_l4_sign((const uint8_t *)payload, strlen(payload), ts, nonce, dev, tok, cli_salt_cb, (void *)salt, o4);

    printf("{\"r1\":%d,\"r2\":%d,\"r3\":%d,\"r3t\":%d,\"rt\":%d,\"r4\":%d,\"tamper\":%u,\"l1\":\"",
           r1, r2, r3, r3t, rt, r4, vmp_l3_tamper_status());
    print_hex(o1, 32); printf("\",\"l2\":\""); print_hex(o2, 32);
    printf("\",\"l3\":\""); print_hex(o3, 32); printf("\",\"l3t\":\""); print_hex(o3t, 32);
    printf("\",\"tok\":\""); print_hex(tok, 32); printf("\",\"l4\":\""); print_hex(o4, 32);
    printf("\"}\n");
    return (r1 == 32 && r2 == 32 && r3 == 32 && r3t == 32 && rt == 32 && r4 == 32 && memcmp(o3, o3t, 32) == 0) ? 0 : 1;
}
