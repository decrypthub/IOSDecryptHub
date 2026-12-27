#include "vmp_bench.h"
#include "vmp_crypto_priv.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* L4: Multi-hop Session Token + Host Callback (JNI/ObjC) + Large Payload (>128KB) Chain.
 * Models real DFP 3-hop token registration + DroidGuard JNI callback + VMP L3 + White-Box L2 chaining.
 */

static uint8_t g_l4_session_token[32];
static int g_l4_has_token = 0;

static void bytes_to_hex(const uint8_t *in, size_t n, char *out) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2] = H[(in[i] >> 4) & 0xf];
        out[i * 2 + 1] = H[in[i] & 0xf];
    }
    out[n * 2] = '\0';
}

VMP_EXPORT int vmp_l4_register_session(const uint8_t *seed, size_t seed_len, uint8_t token_out32[32]) {
    if (!seed || seed_len == 0 || !token_out32) return -1;
    const char *prefix = "VMP4_REG|";
    size_t plen = strlen(prefix);
    uint8_t *buf = (uint8_t *)malloc(plen + seed_len);
    if (!buf) return -2;
    memcpy(buf, prefix, plen);
    memcpy(buf + plen, seed, seed_len);
    uint8_t h[32];
    vmp_sha256_std(buf, plen + seed_len, h);
    free(buf);
    /* Mix through L2 white-box + x30 VM to produce the session token */
    int rc = vmp_l2_sign(h, 32, 1798300001ULL, 0x4C345245u, "VMP4_SESSION", token_out32);
    if (rc != 32) return rc;
    memcpy(g_l4_session_token, token_out32, 32);
    g_l4_has_token = 1;
    return 32;
}

VMP_EXPORT int vmp_l4_sign(const uint8_t *payload, size_t payload_len,
                           uint64_t ts_sec, uint32_t nonce,
                           const char *device_id,
                           const uint8_t session_token32[32],
                           vmp_salt_cb_t salt_cb, void *salt_ctx,
                           uint8_t out32[32]) {
    if (!payload || !device_id || !out32) return -1;
    const uint8_t *tok = session_token32;
    if (!tok) {
        if (!g_l4_has_token) return -10;
        tok = g_l4_session_token;
    }

    char salt[128];
    memset(salt, 0, sizeof(salt));
    if (salt_cb) {
        int sn = salt_cb(salt_ctx, salt, sizeof(salt));
        if (sn <= 0) strcpy(salt, "FALLBACK_SALT");
    } else {
        strcpy(salt, "DEFAULT_L4_SALT");
    }

    /* Fold arbitrary large payload (including >128KB) with session token + host runtime salt */
    char tok_hex[65];
    bytes_to_hex(tok, 32, tok_hex);
    size_t slen = strlen(salt);
    size_t head_len = 5 + slen + 1 + 64 + 1;
    uint8_t *msg = (uint8_t *)malloc(head_len + payload_len);
    if (!msg) return -2;
    size_t pos = 0;
    memcpy(msg + pos, "VMP4|", 5); pos += 5;
    memcpy(msg + pos, salt, slen); pos += slen;
    msg[pos++] = '|';
    memcpy(msg + pos, tok_hex, 64); pos += 64;
    msg[pos++] = '|';
    memcpy(msg + pos, payload, payload_len); pos += payload_len;

    uint8_t digest[32];
    vmp_sha256_std(msg, pos, digest);
    free(msg);

    /* Stage 2: run L3 anonymous-heap permuted register VM over the 32-byte folded digest */
    uint8_t mid32[32];
    int rc3 = vmp_l3_sign(digest, 32, ts_sec, nonce, device_id, mid32);
    if (rc3 != 32) return rc3;

    /* Stage 3: finalize through L2 x30-dispatcher + 151KB white-box AES-128 */
    return vmp_l2_sign(mid32, 32, ts_sec ^ 0x55AAULL, nonce ^ 0xA5A55A5Au, device_id, out32);
}
