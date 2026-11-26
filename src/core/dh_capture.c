// dh_capture.c — 见 dh_capture.h。纯 C 实现, atomic 读 + 互斥存盘。

#include "dh_capture.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

static atomic_int g_sub[DH_CAP_SUB_COUNT];        // 1=捕获, 0=关闭
static atomic_int g_cat_paused[DH_CAP_CAT_COUNT]; // 1=暂停
static atomic_int g_digest[DH_DIGEST_COUNT];
static atomic_ullong g_digest_epoch[DH_DIGEST_COUNT];
static const char *kDigestNames[DH_DIGEST_COUNT] = DH_CAPTURE_DIGEST_NAMES;
static atomic_int g_applying;
static atomic_int g_digest_effective[DH_DIGEST_COUNT];
static atomic_int g_operation[DH_OPERATION_COUNT], g_operation_effective[DH_OPERATION_COUNT];
static atomic_ullong g_operation_epoch[DH_OPERATION_COUNT], g_skipped[DH_OPERATION_COUNT][DH_SKIP_COUNT];
static const char *kOperationNames[DH_OPERATION_COUNT] = DH_CAPTURE_OPERATION_NAMES;
static const dh_cap_sub kOperationParents[DH_OPERATION_COUNT] = { DH_CAP_HMAC, DH_CAP_HMAC, DH_CAP_SYMMETRIC, DH_CAP_SYMMETRIC };
static void refresh_effective(void) {
    for (int i = 0; i < DH_DIGEST_COUNT; i++)
        atomic_store(&g_digest_effective[i], atomic_load(&g_sub[DH_CAP_DIGEST]) && atomic_load(&g_digest[i]));
    for (int i = 0; i < DH_OPERATION_COUNT; i++)
        atomic_store(&g_operation_effective[i], atomic_load(&g_sub[kOperationParents[i]]) && atomic_load(&g_operation[i]));
}

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_conf_path[1024] = {0};

static const char *kSubNames[DH_CAP_SUB_COUNT] = DH_CAPTURE_SUB_NAMES;

static void set_defaults(void) {
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++) atomic_store(&g_sub[i], 1);
    for (int i = 0; i < DH_CAP_CAT_COUNT; i++) atomic_store(&g_cat_paused[i], 0);
    for (int i = 0; i < DH_DIGEST_COUNT; i++) {
        atomic_store(&g_digest[i], 1);
        atomic_fetch_add(&g_digest_epoch[i], 1);
    }
    for (int i = 0; i < DH_OPERATION_COUNT; i++) {
        atomic_store(&g_operation[i], 1); atomic_fetch_add(&g_operation_epoch[i], 1);
        for (int j = 0; j < DH_SKIP_COUNT; j++) atomic_store(&g_skipped[i][j], 0);
    }
    refresh_effective();
}

// v2 格式(按名/索引, 每行一项): 首行 "v2", 后跟 "sub <NAME> <0/1>" 与 "cat <index> <0/1>"。
// 好处: 新增子类/分类时, 旧配置里已有的项按名匹配照常生效, 缺失项保默认、未知项忽略 —— 升级不丢配置。
// 须在持锁状态调用。
static int save_locked(void) {
    if (!g_conf_path[0]) return 0;
    char temp[sizeof(g_conf_path) + 32];
    snprintf(temp, sizeof(temp), "%s.tmp.XXXXXX", g_conf_path);
    int fd = mkstemp(temp);
    if (fd < 0) return 0;
    FILE *f = fdopen(fd, "wb");
    if (!f) { close(fd); unlink(temp); return 0; }
    fprintf(f, "v2\n");
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++)
        fprintf(f, "sub %s %d\n", dh_capture_sub_name((dh_cap_sub)i), atomic_load(&g_sub[i]));
    for (int i = 0; i < DH_CAP_CAT_COUNT; i++)
        fprintf(f, "cat %d %d\n", i, atomic_load(&g_cat_paused[i]));
    // Old v2 readers ignore this new record kind while retaining all legacy sub/cat values.
    for (int i = 0; i < DH_DIGEST_COUNT; i++)
        fprintf(f, "digest %s %d\n", kDigestNames[i], atomic_load(&g_digest[i]));
    for (int i = 0; i < DH_OPERATION_COUNT; i++)
        fprintf(f, "operation %s %d\n", kOperationNames[i], atomic_load(&g_operation[i]));
    int ok = !ferror(f) && fflush(f) == 0 && fsync(fd) == 0;
    if (fclose(f) != 0) ok = 0;
    if (ok && rename(temp, g_conf_path) != 0) ok = 0;
    if (!ok) unlink(temp);
    return ok;
}

void dh_capture_load(const char *confPath) {
    pthread_mutex_lock(&g_lock);
    set_defaults();
    if (confPath) {
        strncpy(g_conf_path, confPath, sizeof(g_conf_path) - 1);
        g_conf_path[sizeof(g_conf_path) - 1] = '\0';
    }
    if (g_conf_path[0]) {
        FILE *f = fopen(g_conf_path, "rb");
        if (f) {
            char line[160];
            if (fgets(line, sizeof(line), f) && strncmp(line, "v2", 2) == 0) {
                // v2: 按名/索引解析, 已有项覆盖默认, 缺失/未知不影响
                char name[80]; int idx, val;
                while (fgets(line, sizeof(line), f)) {
                    if (sscanf(line, "sub %79s %d", name, &val) == 2) {
                        for (int i = 0; i < DH_CAP_SUB_COUNT; i++)
                            if (strcmp(name, dh_capture_sub_name((dh_cap_sub)i)) == 0) { atomic_store(&g_sub[i], val ? 1 : 0); break; }
                    } else if (sscanf(line, "cat %d %d", &idx, &val) == 2) {
                        if (idx >= 0 && idx < DH_CAP_CAT_COUNT) atomic_store(&g_cat_paused[idx], val ? 1 : 0);
                    } else if (sscanf(line, "digest %79s %d", name, &val) == 2) {
                        for (int i = 0; i < DH_DIGEST_COUNT; i++)
                            if (strcmp(name, kDigestNames[i]) == 0) { atomic_store(&g_digest[i], val ? 1 : 0); break; }
                    } else if (sscanf(line, "operation %79s %d", name, &val) == 2) {
                        for (int i = 0; i < DH_OPERATION_COUNT; i++)
                            if (strcmp(name, kOperationNames[i]) == 0) { atomic_store(&g_operation[i], val ? 1 : 0); break; }
                    }
                }
            } else {
                // 旧位置格式(v1): 回到文件头, 仅当项数完全匹配才采用(fail-safe), 否则保持默认。
                fseek(f, 0, SEEK_SET);
                const int total = DH_CAP_SUB_COUNT + DH_CAP_CAT_COUNT;
                int vals[DH_CAP_SUB_COUNT + DH_CAP_CAT_COUNT];
                int n = 0, v;
                while (n < total && fscanf(f, "%d", &v) == 1) vals[n++] = v;
                if (n == total) {
                    for (int i = 0; i < DH_CAP_SUB_COUNT; i++)  atomic_store(&g_sub[i], vals[i] ? 1 : 0);
                    for (int i = 0; i < DH_CAP_CAT_COUNT; i++)  atomic_store(&g_cat_paused[i], vals[DH_CAP_SUB_COUNT + i] ? 1 : 0);
                }
            }
            fclose(f);
        }
    }
    refresh_effective();
    pthread_mutex_unlock(&g_lock);
}

int dh_capture_sub_enabled(dh_cap_sub sub) {
    if (sub < 0 || sub >= DH_CAP_SUB_COUNT) return 1;
    return !atomic_load(&g_applying) && atomic_load(&g_sub[sub]);
}

void dh_capture_set_sub(dh_cap_sub sub, int on) {
    if (sub < 0 || sub >= DH_CAP_SUB_COUNT) return;
    pthread_mutex_lock(&g_lock);
    int previous = atomic_exchange(&g_sub[sub], on ? 1 : 0);
    if (sub == DH_CAP_DIGEST && previous != (on ? 1 : 0))
        for (int i = 0; i < DH_DIGEST_COUNT; i++) atomic_fetch_add(&g_digest_epoch[i], 1);
    if (previous != (on ? 1 : 0))
        for (int i = 0; i < DH_OPERATION_COUNT; i++) if (kOperationParents[i] == sub) atomic_fetch_add(&g_operation_epoch[i], 1);
    refresh_effective();
    save_locked(); pthread_mutex_unlock(&g_lock);
}

const char *dh_capture_sub_name(dh_cap_sub sub) {
    if (sub < 0 || sub >= DH_CAP_SUB_COUNT) return "";
    return kSubNames[sub];
}

const char *dh_capture_digest_name(dh_cap_digest digest) {
    return digest >= 0 && digest < DH_DIGEST_COUNT ? kDigestNames[digest] : "";
}

int dh_capture_digest_configured(dh_cap_digest digest) {
    return digest >= 0 && digest < DH_DIGEST_COUNT ? atomic_load(&g_digest[digest]) : 0;
}

int dh_capture_digest_enabled(dh_cap_digest digest) {
    return digest >= 0 && digest < DH_DIGEST_COUNT ? atomic_load(&g_digest_effective[digest]) : 0;
}

unsigned long long dh_capture_digest_epoch(dh_cap_digest digest) {
    return digest >= 0 && digest < DH_DIGEST_COUNT ? atomic_load(&g_digest_epoch[digest]) : 0;
}

void dh_capture_set_digest(dh_cap_digest digest, int on) {
    if (digest < 0 || digest >= DH_DIGEST_COUNT) return;
    pthread_mutex_lock(&g_lock);
    int previous = atomic_exchange(&g_digest[digest], on ? 1 : 0);
    if (previous != (on ? 1 : 0)) atomic_fetch_add(&g_digest_epoch[digest], 1);
    refresh_effective();
    save_locked();
    pthread_mutex_unlock(&g_lock);
}

int dh_capture_cat_paused(int cat) {
    if (cat < 0 || cat >= DH_CAP_CAT_COUNT) return 0;
    return atomic_load(&g_cat_paused[cat]);
}

void dh_capture_set_cat_paused(int cat, int paused) {
    if (cat < 0 || cat >= DH_CAP_CAT_COUNT) return;
    pthread_mutex_lock(&g_lock);
    atomic_store(&g_cat_paused[cat], paused ? 1 : 0);
    save_locked(); pthread_mutex_unlock(&g_lock);
}

void dh_capture_copy_policy(int groups[DH_CAP_SUB_COUNT], int digests[DH_DIGEST_COUNT]) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++) groups[i] = atomic_load(&g_sub[i]);
    for (int i = 0; i < DH_DIGEST_COUNT; i++) digests[i] = atomic_load(&g_digest[i]);
    pthread_mutex_unlock(&g_lock);
}

const char *dh_capture_operation_name(dh_cap_operation op) { return op >= 0 && op < DH_OPERATION_COUNT ? kOperationNames[op] : ""; }
dh_cap_sub dh_capture_operation_parent(dh_cap_operation op) { return op >= 0 && op < DH_OPERATION_COUNT ? kOperationParents[op] : DH_CAP_SUB_COUNT; }
int dh_capture_operation_configured(dh_cap_operation op) { return op >= 0 && op < DH_OPERATION_COUNT ? atomic_load(&g_operation[op]) : 0; }
int dh_capture_operation_enabled(dh_cap_operation op) { return op >= 0 && op < DH_OPERATION_COUNT ? atomic_load(&g_operation_effective[op]) : 0; }
unsigned long long dh_capture_operation_epoch(dh_cap_operation op) { return op >= 0 && op < DH_OPERATION_COUNT ? atomic_load(&g_operation_epoch[op]) : 0; }
void dh_capture_set_operation(dh_cap_operation op, int on) {
    if (op < 0 || op >= DH_OPERATION_COUNT) return;
    pthread_mutex_lock(&g_lock);
    if (atomic_exchange(&g_operation[op], on ? 1 : 0) != (on ? 1 : 0)) atomic_fetch_add(&g_operation_epoch[op], 1);
    refresh_effective(); save_locked(); pthread_mutex_unlock(&g_lock);
}
void dh_capture_note_skipped(dh_cap_operation op, dh_cap_skip_reason reason) {
    if (op >= 0 && op < DH_OPERATION_COUNT && reason >= 0 && reason < DH_SKIP_COUNT) atomic_fetch_add(&g_skipped[op][reason], 1);
}
unsigned long long dh_capture_skipped_count(dh_cap_operation op, dh_cap_skip_reason reason) {
    return op >= 0 && op < DH_OPERATION_COUNT && reason >= 0 && reason < DH_SKIP_COUNT ? atomic_load(&g_skipped[op][reason]) : 0;
}
void dh_capture_copy_policy_v2(int groups[DH_CAP_SUB_COUNT], int digests[DH_DIGEST_COUNT], int operations[DH_OPERATION_COUNT]) {
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++) groups[i] = atomic_load(&g_sub[i]);
    for (int i = 0; i < DH_DIGEST_COUNT; i++) digests[i] = atomic_load(&g_digest[i]);
    for (int i = 0; i < DH_OPERATION_COUNT; i++) operations[i] = atomic_load(&g_operation[i]);
    pthread_mutex_unlock(&g_lock);
}
static int apply_policy(const int *groups, const int *digests, const int *operations) {
    if (!groups || !digests) return 0;
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++) if (groups[i] != 0 && groups[i] != 1) return 0;
    for (int i = 0; i < DH_DIGEST_COUNT; i++) if (digests[i] != 0 && digests[i] != 1) return 0;
    if (operations) for (int i = 0; i < DH_OPERATION_COUNT; i++) if (operations[i] != 0 && operations[i] != 1) return 0;
    pthread_mutex_lock(&g_lock);
    atomic_store(&g_applying, 1);
    int parentChanged = atomic_load(&g_sub[DH_CAP_DIGEST]) != groups[DH_CAP_DIGEST];
    for (int i = 0; i < DH_OPERATION_COUNT; i++) {
        if (atomic_load(&g_sub[kOperationParents[i]]) != groups[kOperationParents[i]] ||
            (operations && atomic_load(&g_operation[i]) != operations[i])) atomic_fetch_add(&g_operation_epoch[i], 1);
        if (operations) atomic_store(&g_operation[i], operations[i]);
    }
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++) atomic_store(&g_sub[i], groups[i]);
    for (int i = 0; i < DH_DIGEST_COUNT; i++) {
        if (parentChanged || atomic_load(&g_digest[i]) != digests[i]) atomic_fetch_add(&g_digest_epoch[i], 1);
        atomic_store(&g_digest[i], digests[i]);
    }
    // Per-leaf effective atoms avoid a transient enabled parent/disabled-child combination,
    // and do not invalidate unrelated streams when another group changes.
    refresh_effective(); atomic_store(&g_applying, 0);
    int mirrored = save_locked(); pthread_mutex_unlock(&g_lock); return mirrored;
}
int dh_capture_apply_policy(const int groups[DH_CAP_SUB_COUNT], const int digests[DH_DIGEST_COUNT]) {
    return apply_policy(groups, digests, NULL); // Legacy writers never reset operation leaves.
}
int dh_capture_apply_policy_v2(const int groups[DH_CAP_SUB_COUNT], const int digests[DH_DIGEST_COUNT], const int operations[DH_OPERATION_COUNT]) {
    return operations ? apply_policy(groups, digests, operations) : 0;
}
