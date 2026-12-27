#include "vmp_bench.h"
#include "vmp_crypto_priv.h"
#include "generated_vmp_assets.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

/* Runtime-cached function pointer for gettimeofday (mirrors Taobao libsgmainso
 * calling libc gettimeofday through a cached pointer, bypassing single-slot GOT hooks).
 */
typedef int (*vmp_gtod_fn)(struct timeval *, void *);
static volatile vmp_gtod_fn g_cached_gtod = NULL;

static uint64_t l1_get_time_sec(void) {
    vmp_gtod_fn fn = g_cached_gtod;
    if (!fn) {
        fn = (vmp_gtod_fn)gettimeofday;
        g_cached_gtod = fn;
    }
    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    fn(&tv, NULL);
    return (uint64_t)tv.tv_sec;
}

/* Hand-flattened modified RC4 (+0x1a PRGA delta, mirrors Pinduoduo x-p1 modified RC4) */
VMP_NOINLINE static void l1_mod_rc4_flat(const uint8_t *key, size_t klen,
                                         const uint8_t *in, size_t len, uint8_t *out) {
    uint8_t s[256];
    size_t i = 0, idx = 0;
    uint32_t j = 0;
    volatile uint32_t state = 0x51A0u;

    while (state != 0x9999u) {
        switch (state) {
        case 0x51A0u:
            for (i = 0; i < 256; i++) s[i] = (uint8_t)i;
            i = 0;
            j = 0;
            state = 0x73B2u;
            break;
        case 0x73B2u:
            if (i < 256) {
                j = (j + s[i] + key[i % klen]) & 0xffu;
                uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
                i++;
                state = 0x73B2u;
            } else {
                i = 0;
                j = 0;
                idx = 0;
                state = 0x8C41u;
            }
            break;
        case 0x8C41u:
            if (idx < len) {
                i = (i + 1u) & 0xffu;
                j = (j + s[i]) & 0xffu;
                uint8_t tmp = s[i]; s[i] = s[j]; s[j] = tmp;
                uint8_t k = s[(s[i] + s[j] + VMP_L1_RC4_DELTA) & 0xffu];
                out[idx] = (uint8_t)(in[idx] ^ k);
                idx++;
                state = 0x8C41u;
            } else {
                state = 0x9999u;
            }
            break;
        default:
            state = 0x9999u;
            break;
        }
    }
}

VMP_EXPORT int vmp_l1_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id, uint8_t out32[32]) {
    if (!payload || !device_id || !out32) return -1;
    if (ts_sec == 0) ts_sec = l1_get_time_sec();

    uint8_t salt[sizeof(VMP_L1_SALT_ENC)];
    uint8_t rc4_prefix[sizeof(VMP_L1_RC4_KEY_ENC)];
    uint8_t digest[32];
    uint8_t rc4_key[sizeof(VMP_L1_RC4_KEY_ENC) + 4];
    char meta[128];
    uint8_t *msg = NULL;
    size_t msg_len = 0;
    size_t dev_len = strlen(device_id);
    int meta_n = 0;

    volatile uint32_t st = 0x1011u;
    while (st != 0xFFFFu) {
        switch (st) {
        case 0x1011u:
            vmp_dec_str(salt, VMP_L1_SALT_ENC, sizeof(salt), VMP_L1_STR_KEY);
            vmp_dec_str(rc4_prefix, VMP_L1_RC4_KEY_ENC, sizeof(rc4_prefix), VMP_L1_STR_KEY);
            st = 0x2044u;
            break;
        case 0x2044u:
            meta_n = snprintf(meta, sizeof(meta), "|%llu|%08x|",
                              (unsigned long long)ts_sec, (unsigned)nonce);
            if (meta_n <= 0 || (size_t)meta_n >= sizeof(meta)) return -2;
            msg_len = payload_len + (size_t)meta_n + dev_len + 1 + sizeof(salt);
            msg = (uint8_t *)malloc(msg_len);
            if (!msg) return -3;
            memcpy(msg, payload, payload_len);
            memcpy(msg + payload_len, meta, (size_t)meta_n);
            memcpy(msg + payload_len + (size_t)meta_n, device_id, dev_len);
            msg[payload_len + (size_t)meta_n + dev_len] = '|';
            memcpy(msg + payload_len + (size_t)meta_n + dev_len + 1, salt, sizeof(salt));
            st = 0x3088u;
            break;
        case 0x3088u:
            vmp_sha256_iv(msg, msg_len, VMP_L1_SHA256_IV, digest);
            free(msg);
            msg = NULL;
            st = 0x40CCu;
            break;
        case 0x40CCu:
            memcpy(rc4_key, rc4_prefix, sizeof(rc4_prefix));
            rc4_key[sizeof(rc4_prefix) + 0] = (uint8_t)(ts_sec & 0xffu);
            rc4_key[sizeof(rc4_prefix) + 1] = (uint8_t)((ts_sec >> 8) & 0xffu);
            rc4_key[sizeof(rc4_prefix) + 2] = (uint8_t)((ts_sec >> 16) & 0xffu);
            rc4_key[sizeof(rc4_prefix) + 3] = (uint8_t)((ts_sec >> 24) & 0xffu);
            l1_mod_rc4_flat(rc4_key, sizeof(rc4_key), digest, 32, out32);
            st = 0xFFFFu;
            break;
        default:
            if (msg) free(msg);
            return -4;
        }
    }
    return 32;
}
