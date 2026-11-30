// Built-in function wrappers only; registered names and original slots have static lifetime.
#include "dh_dlsym_redirect.h"
#include <pthread.h>
#include <string.h>
#if defined(__arm64e__)
#include <ptrauth.h>
#define DH_CODE_ADDRESS(p) ptrauth_strip((p), ptrauth_key_asia)
#else
#define DH_CODE_ADDRESS(p) (p)
#endif
#define DH_DLSYM_MAX 160
static struct {
    const char *name;
    void *replacement;
    void **original;
} g_table[DH_DLSYM_MAX];
static size_t g_count;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

void dh_dlsym_register_rebindings(const struct rebinding *r, size_t n) {
    if (!r) return;
    pthread_mutex_lock(&g_lock);
    for (size_t i = 0; i < n; i++) {
        if (!r[i].name || !*r[i].name || !r[i].replacement || !r[i].replaced) continue;
        size_t j;
        for (j = 0; j < g_count; j++)
            if (strcmp(g_table[j].name, r[i].name) == 0) break;
        if (j == g_count) {
            if (g_count == DH_DLSYM_MAX) continue;
            g_count++;
        }
        g_table[j].name = r[i].name;
        g_table[j].replacement = r[i].replacement;
        g_table[j].original = r[i].replaced;
    }
    pthread_mutex_unlock(&g_lock);
}

void *dh_dlsym_redirect_lookup(const char *symbol, void *resolved) {
    // Never manufacture a function where the real dlsym failed.
    if (!symbol || !*symbol || !resolved) return NULL;
    void *result = NULL;
    pthread_mutex_lock(&g_lock);
    // Do not initialize an original from any of our wrappers (including aliases).
    for (size_t i = 0; i < g_count; i++)
        if (DH_CODE_ADDRESS(resolved) == DH_CODE_ADDRESS(g_table[i].replacement)) goto done;
    for (size_t i = 0; i < g_count; i++) {
        if (strcmp(g_table[i].name, symbol) != 0) continue;
        void *original = __atomic_load_n(g_table[i].original, __ATOMIC_ACQUIRE);
        if (!original) {
            // Keep the real dlsym pointer, including its arm64e function signature.
            // Stripping is only for identity comparison, never for this stored value.
            void *empty = NULL;
            __atomic_compare_exchange_n(g_table[i].original, &empty, resolved, 0,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            original = __atomic_load_n(g_table[i].original, __ATOMIC_ACQUIRE);
        }
        // An explicit handle may resolve a different provider than our original.
        // In that case preserve its real function instead of routing to the wrong ABI/provider.
        if (DH_CODE_ADDRESS(original) == DH_CODE_ADDRESS(resolved)) result = g_table[i].replacement;
        break;
    }
done:
    pthread_mutex_unlock(&g_lock);
    return result;
}
