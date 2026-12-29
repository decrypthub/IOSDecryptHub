/* Native macOS host contract test for two-tier Mach sandbox-extension and
 * authenticated loopback fallback transport (Issue #29: palera1n Rootless).
 *
 * Exercises:
 *   1) Built-in RFC 6234/2104 SHA-256 + HMAC-SHA256 against RFC 4231 vectors.
 *   2) Compile-time _Static_assert parity against macOS <sys/proc_info.h>.
 *   3) Tier 1: bootstrap_look_up denial -> sandbox_extension_consume -> retry.
 *   4) Fail-closed validation of writable/symlink/mismatched ipc-bootstrap.conf.
 *   5) Tier 2: real 127.0.0.1 loopback server + fork() child client + REAL XNU
 *      sysctl(KERN_PROC_ALL) + proc_pidinfo/proc_pidfdinfo kernel PID verify,
 *      in-process loopback cache, internal FD marker, and tampered-tag rejection.
 */
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IDH_TEST_HOST_TRANSPORT 1

static int g_lookup_mode = 0; /* 0=deny_always, 1=allow_after_consume */
static int g_lookup_calls = 0;
static int g_consume_calls = 0;
static int g_release_calls = 0;
static int g_marked_fds = 0;
static char g_last_consumed[2][256];
static uint64_t g_last_nonce[2];

static kern_return_t mock_bootstrap_look_up(mach_port_t bp, const char *service, mach_port_t *port) {
    (void)bp;
    g_lookup_calls++;
    if (strcmp(service, "cy:com.decrypthub.idhjd.ipc.v4") != 0) return BOOTSTRAP_UNKNOWN_SERVICE;
    if (g_lookup_mode == 1 && g_consume_calls >= 2) {
        *port = 77;
        return KERN_SUCCESS;
    }
    return BOOTSTRAP_NOT_PRIVILEGED;
}

static kern_return_t mock_mach_port_allocate(ipc_space_t t, mach_port_right_t r, mach_port_name_t *p) {
    (void)t; (void)r; *p = 88; return KERN_SUCCESS;
}
static kern_return_t mock_mach_port_deallocate(ipc_space_t t, mach_port_name_t p) {
    (void)t; (void)p; return KERN_SUCCESS;
}
static kern_return_t mock_mach_port_mod_refs(ipc_space_t t, mach_port_name_t p, mach_port_right_t r, mach_port_delta_t d) {
    (void)t; (void)p; (void)r; (void)d; return KERN_SUCCESS;
}
static void mock_mach_msg_destroy(mach_msg_header_t *h) { (void)h; }
static int mock_fileport_makefd(mach_port_t p) { (void)p; return 99; }
static int mock_fileport_makeport(int fd, mach_port_t *p) { (void)fd; *p = 98; return 0; }

static int64_t mock_sandbox_extension_consume(const char *token) {
    if (!token || !token[0]) return -1;
    if (g_consume_calls < 2) {
        strlcpy(g_last_consumed[g_consume_calls], token, sizeof(g_last_consumed[0]));
    }
    g_consume_calls++;
    return 100 + g_consume_calls;
}
static int mock_sandbox_extension_release(int64_t handle) {
    (void)handle;
    g_release_calls++;
    return 0;
}
static char *mock_sandbox_extension_issue_mach(const char *ext_class, const char *name, uint32_t flags) {
    (void)flags;
    char *out = (char *)malloc(256);
    if (!out) return NULL;
    snprintf(out, 256, "mocktoken;%s;%s", ext_class, name);
    return out;
}
static void *mock_dlsym(void *handle, const char *symbol) {
    if (!strcmp(symbol, "sandbox_extension_consume")) return (void *)mock_sandbox_extension_consume;
    if (!strcmp(symbol, "sandbox_extension_release")) return (void *)mock_sandbox_extension_release;
    if (!strcmp(symbol, "sandbox_extension_issue_mach")) return (void *)mock_sandbox_extension_issue_mach;
    return dlsym(handle, symbol);
}

static mach_msg_return_t mock_mach_msg(mach_msg_header_t *h, mach_msg_option_t o,
                                       mach_msg_size_t snd, mach_msg_size_t rcv,
                                       mach_port_name_t name, mach_msg_timeout_t ms,
                                       mach_port_name_t notify);

#define bootstrap_look_up mock_bootstrap_look_up
#define mach_port_allocate mock_mach_port_allocate
#define mach_port_deallocate mock_mach_port_deallocate
#define mach_port_mod_refs mock_mach_port_mod_refs
#define mach_msg mock_mach_msg
#define mach_msg_destroy mock_mach_msg_destroy
#define fileport_makefd mock_fileport_makefd
#define fileport_makeport mock_fileport_makeport
#define dlsym mock_dlsym

#ifndef IDH_MACH_SOURCE
#define IDH_MACH_SOURCE "../src/session/idh_mach_transport.c"
#endif
#include IDH_MACH_SOURCE

#undef dlsym
#undef fileport_makeport
#undef fileport_makefd
#undef mach_msg_destroy
#undef mach_msg
#undef mach_port_mod_refs
#undef mach_port_deallocate
#undef mach_port_allocate
#undef bootstrap_look_up

static mach_msg_return_t mock_mach_msg(mach_msg_header_t *h, mach_msg_option_t o,
                                       mach_msg_size_t snd, mach_msg_size_t rcv,
                                       mach_port_name_t name, mach_msg_timeout_t ms,
                                       mach_port_name_t notify) {
    (void)snd; (void)rcv; (void)name; (void)ms; (void)notify;
    if (o & MACH_SEND_MSG) {
        Hello *req = (Hello *)h;
        memcpy(g_last_nonce, req->nonce, sizeof(g_last_nonce));
        return KERN_SUCCESS;
    }
    Receive *b = (Receive *)h;
    memset(b, 0, sizeof(*b));
    Offer *q = &b->offer.m;
    q->h.msgh_size = sizeof(*q);
    q->h.msgh_id = IDH_MACH_MSG + 1;
    q->h.msgh_bits = MACH_MSGH_BITS_COMPLEX;
    q->body.msgh_descriptor_count = 1;
    q->endpoint.name = 60;
    q->endpoint.type = MACH_MSG_PORT_DESCRIPTOR;
    q->endpoint.disposition = MACH_MSG_TYPE_PORT_SEND;
    q->protocol = IDH_MACH_PROTOCOL;
    memcpy(q->nonce, g_last_nonce, sizeof(g_last_nonce));
    size_t off = (q->h.msgh_size + 3u) & ~(size_t)3u;
    mach_msg_audit_trailer_t *t = (mach_msg_audit_trailer_t *)(b->bytes + off);
    t->msgh_trailer_type = MACH_MSG_TRAILER_FORMAT_0;
    t->msgh_trailer_size = sizeof(*t);
    t->msgh_audit.val[1] = 0;   /* root daemon */
    t->msgh_audit.val[5] = 333; /* daemon pid */
    t->msgh_audit.val[7] = 77;
    return KERN_SUCCESS;
}

static unsigned g_passed = 0, g_failed = 0;
static void check(int cond, const char *name) {
    printf("%s %s\n", cond ? "PASS" : "FAIL", name);
    if (cond) g_passed++; else g_failed++;
}

static void mark_fd_cb(int fd) {
    if (fd >= 0) g_marked_fds++;
}

static void reset_transport_caches(void) {
    pthread_mutex_lock(&g_transport_cache_lock);
    g_consumed_ext_daemon_pid = 0;
    g_consumed_ext_handles[0] = -1;
    g_consumed_ext_handles[1] = -1;
    g_prefer_loopback_daemon_pid = 0;
    g_prefer_loopback_port = 0;
    memset(g_prefer_loopback_key, 0, sizeof(g_prefer_loopback_key));
    pthread_mutex_unlock(&g_transport_cache_lock);
}

static void test_rfc4231_hmac_vectors(void) {
    /* RFC 4231 Test Case 1 */
    uint8_t k1[20];
    memset(k1, 0x0b, sizeof(k1));
    const uint8_t d1[] = "Hi There";
    const uint8_t e1[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };
    uint8_t out[32];
    idh_hmac_sha256(k1, sizeof(k1), d1, sizeof(d1) - 1, out);
    check(memcmp(out, e1, 32) == 0, "rfc4231_hmac_sha256_case1");

    /* RFC 4231 Test Case 2 */
    const uint8_t k2[] = "Jefe";
    const uint8_t d2[] = "what do ya want for nothing?";
    const uint8_t e2[32] = {
        0x5b,0xdc,0xc1,0x46,0xbf,0x60,0x75,0x4e,0x6a,0x04,0x24,0x26,0x08,0x95,0x75,0xc7,
        0x5a,0x00,0x3f,0x08,0x9d,0x27,0x39,0x83,0x9d,0xec,0x58,0xb9,0x64,0xec,0x38,0x43
    };
    idh_hmac_sha256(k2, sizeof(k2) - 1, d2, sizeof(d2) - 1, out);
    check(memcmp(out, e2, 32) == 0, "rfc4231_hmac_sha256_case2");

    /* RFC 4231 Test Case 6 (key > 64 bytes) */
    uint8_t k6[131];
    memset(k6, 0xaa, sizeof(k6));
    const uint8_t d6[] = "Test Using Larger Than Block-Size Key - Hash Key First";
    const uint8_t e6[32] = {
        0x60,0xe4,0x31,0x59,0x1e,0xe0,0xb6,0x7f,0x0d,0x8a,0x26,0xaa,0xcb,0xf5,0xb7,0x7f,
        0x8e,0x0b,0xc6,0x21,0x37,0x28,0xc5,0x14,0x05,0x46,0x04,0x0f,0x0e,0xe3,0x7f,0x54
    };
    idh_hmac_sha256(k6, sizeof(k6), d6, sizeof(d6) - 1, out);
    check(memcmp(out, e6, 32) == 0, "rfc4231_hmac_sha256_case6_long_key");
}

static void test_tier1_mach_extension_and_state_guards(const char *dir) {
    char conf[PATH_MAX];
    snprintf(conf, sizeof(conf), "%s/ipc-bootstrap.conf", dir);
    setenv("IDH_TEST_BOOTSTRAP_CONF", conf, 1);

    check(IDHMachPublishBootstrapState(IDH_MACH_SERVICE, NULL) == 0, "publish_bootstrap_state_with_extensions");
    struct stat st;
    check(lstat(conf, &st) == 0 && (st.st_mode & 0777) == 0644, "bootstrap_state_mode_is_0644");

    /* Tier 1: first lookup fails -> consume both tokens -> second lookup succeeds */
    reset_transport_caches();
    g_lookup_mode = 1; g_lookup_calls = 0; g_consume_calls = 0;
    IDHMachPeer peer;
    int fd = IDHMachClientOpen(IDH_MACH_SERVICE, 200, &peer);
    check(fd == 99 && peer.transport == IDH_TRANSPORT_MACH_EXT && g_lookup_calls == 2 && g_consume_calls == 2,
          "tier1_consumes_mach_extensions_and_retries_lookup");
    check(strstr(g_last_consumed[0], "com.apple.app-sandbox.mach") != NULL &&
          strstr(g_last_consumed[1], "com.apple.security.exception.mach-lookup.global-name") != NULL,
          "tier1_issues_both_app_and_system_extension_classes");

    /* Security guard: reject group/world writable file */
    check(chmod(conf, 0666) == 0, "setup_writable_conf");
    reset_transport_caches();
    g_lookup_mode = 1; g_lookup_calls = 0; g_consume_calls = 0;
    fd = IDHMachClientOpen(IDH_MACH_SERVICE, 200, &peer);
    check(fd < 0 && g_consume_calls == 0 && !strcmp(peer.detail, "bootstrap_state"),
          "reject_world_writable_bootstrap_state");
    (void)chmod(conf, 0644);

    /* Security guard: reject symlink */
    char link_path[PATH_MAX];
    snprintf(link_path, sizeof(link_path), "%s/ipc-bootstrap-link.conf", dir);
    (void)unlink(link_path);
    check(symlink(conf, link_path) == 0, "setup_symlink_conf");
    setenv("IDH_TEST_BOOTSTRAP_CONF", link_path, 1);
    reset_transport_caches();
    g_lookup_mode = 1; g_consume_calls = 0;
    fd = IDHMachClientOpen(IDH_MACH_SERVICE, 200, &peer);
    check(fd < 0 && g_consume_calls == 0, "reject_symlink_bootstrap_state");
    (void)unlink(link_path);
    setenv("IDH_TEST_BOOTSTRAP_CONF", conf, 1);
}

static void test_tier2_loopback_with_real_kernel_pid_verify(const char *dir) {
    char conf[PATH_MAX];
    snprintf(conf, sizeof(conf), "%s/ipc-bootstrap.conf", dir);
    setenv("IDH_TEST_BOOTSTRAP_CONF", conf, 1);

    IDHLoopbackServer srv;
    check(IDHLoopbackServerListen(&srv) == 0 && srv.listen_fd >= 0 && srv.port > 0, "loopback_server_listen");
    check(IDHMachPublishBootstrapState(IDH_MACH_SERVICE, &srv) == 0, "publish_bootstrap_state_with_loopback");

    int ready_pipe[2];
    check(pipe(ready_pipe) == 0, "setup_sync_pipe");

    /* Fork a real child process so parent verifies genuine kernel 4-tuple PID
     * via sysctl(KERN_PROC_ALL) + proc_pidinfo + proc_pidfdinfo + proc_pidpath. */
    pid_t child = fork();
    if (child == 0) {
        close(ready_pipe[0]);
        close(srv.listen_fd);
        reset_transport_caches();
        g_lookup_mode = 0; /* Mach stays denied even after extension consume */
        g_lookup_calls = 0;
        g_marked_fds = 0;
        IDHTransportSetInternalFDMarker(mark_fd_cb);

        /* First call: probes Mach -> extension -> falls back to loopback and caches */
        IDHMachPeer daemon;
        int fd1 = IDHMachClientOpen(IDH_MACH_SERVICE, 1000, &daemon);
        if (fd1 < 0 || daemon.transport != IDH_TRANSPORT_LOOPBACK || g_marked_fds < 1) _exit(10);
        const char ping1[] = "PING1";
        if (send(fd1, ping1, 5, 0) != 5) _exit(11);
        char pong1[8] = {0};
        if (recv(fd1, pong1, 5, 0) != 5 || memcmp(pong1, "PONG1", 5) != 0) _exit(12);
        close(fd1);

        /* Second call: hits in-process loopback cache (zero new Mach lookups) */
        int before = g_lookup_calls;
        int fd2 = IDHMachClientOpen(IDH_MACH_SERVICE, 1000, &daemon);
        if (fd2 < 0 || daemon.transport != IDH_TRANSPORT_LOOPBACK || g_lookup_calls != before) _exit(13);
        const char ping2[] = "PING2";
        if (send(fd2, ping2, 5, 0) != 5) _exit(14);
        char pong2[8] = {0};
        if (recv(fd2, pong2, 5, 0) != 5 || memcmp(pong2, "PONG2", 5) != 0) _exit(15);
        close(fd2);

        /* Third call: raw tampered Hello must be rejected by server */
        int bad = socket(AF_INET, SOCK_STREAM, 0);
        if (bad < 0) _exit(16);
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons(srv.port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(bad, (struct sockaddr *)&a, sizeof(a)) != 0) _exit(17);
        uint8_t bogus[IDH_LOOPBACK_HELLO_LEN];
        memset(bogus, 0x42, sizeof(bogus));
        (void)send(bad, bogus, sizeof(bogus), 0);
        char tmp[8];
        ssize_t r = recv(bad, tmp, sizeof(tmp), 0);
        close(bad);
        if (r > 0) _exit(18);

        (void)write(ready_pipe[1], "K", 1);
        close(ready_pipe[1]);
        _exit(0);
    }

    close(ready_pipe[1]);
    check(child > 0, "fork_child_for_real_kernel_peer_verify");
    if (child > 0) {
        /* Handle 2 valid connections + 1 tampered connection */
        for (int round = 0; round < 3; round++) {
            struct pollfd pfd = {.fd = srv.listen_fd, .events = POLLIN};
            int pr = poll(&pfd, 1, 2000);
            check(pr == 1, round < 2 ? "server_poll_valid_client" : "server_poll_tampered_client");
            int cfd = accept(srv.listen_fd, NULL, NULL);
            check(cfd >= 0, "server_accept_client");
            if (cfd >= 0) {
                int fl = fcntl(cfd, F_GETFL, 0);
                if (fl >= 0) (void)fcntl(cfd, F_SETFL, fl & ~O_NONBLOCK);
                IDHMachPeer app;
                int vrc = IDHLoopbackServerVerifyClient(&srv, cfd, 1000, &app);
                if (round < 2) {
                    check(vrc == 0 && app.pid == child && app.transport == IDH_TRANSPORT_LOOPBACK && app.executable[0] == '/',
                          round == 0 ? "tier2_real_kernel_4tuple_verify_first" : "tier2_real_kernel_4tuple_verify_cached");
                    if (vrc == 0) {
                        char buf[8] = {0};
                        ssize_t nr = recv(cfd, buf, 5, 0);
                        check(nr == 5 && memcmp(buf, round == 0 ? "PING1" : "PING2", 5) == 0, "tier2_echo_request");
                        (void)send(cfd, round == 0 ? "PONG1" : "PONG2", 5, 0);
                    }
                } else {
                    check(vrc < 0 && errno == EACCES, "tier2_rejects_tampered_client_hello");
                }
                close(cfd);
            }
        }
        char done = 0;
        (void)read(ready_pipe[0], &done, 1);
        int status = 0;
        (void)waitpid(child, &status, 0);
        check(WIFEXITED(status) && WEXITSTATUS(status) == 0 && done == 'K', "child_tier2_cache_marker_and_reject_checks");
    }
    close(ready_pipe[0]);
    close(srv.listen_fd);
}

static void test_tier2_rejects_forged_server_welcome(const char *dir) {
    char conf[PATH_MAX];
    snprintf(conf, sizeof(conf), "%s/ipc-bootstrap.conf", dir);
    setenv("IDH_TEST_BOOTSTRAP_CONF", conf, 1);

    IDHLoopbackServer fake_srv;
    check(IDHLoopbackServerListen(&fake_srv) == 0, "forged_server_listen");
    check(IDHMachPublishBootstrapState(IDH_MACH_SERVICE, &fake_srv) == 0, "publish_state_for_forged_server");

    pid_t child = fork();
    if (child == 0) {
        struct pollfd pfd = {.fd = fake_srv.listen_fd, .events = POLLIN};
        if (poll(&pfd, 1, 2000) == 1) {
            int cfd = accept(fake_srv.listen_fd, NULL, NULL);
            if (cfd >= 0) {
                uint8_t hello[IDH_LOOPBACK_HELLO_LEN];
                (void)recv(cfd, hello, sizeof(hello), MSG_WAITALL);
                uint8_t bad_welcome[IDH_LOOPBACK_WELCOME_LEN];
                idh_put_be32(bad_welcome, IDH_LOOPBACK_WELCOME_MAGIC);
                idh_put_be32(bad_welcome + 4, IDH_MACH_PROTOCOL);
                memset(bad_welcome + 8, 0xee, 32); /* forged HMAC */
                (void)send(cfd, bad_welcome, sizeof(bad_welcome), 0);
                close(cfd);
            }
        }
        close(fake_srv.listen_fd);
        _exit(0);
    }

    close(fake_srv.listen_fd);
    reset_transport_caches();
    g_lookup_mode = 0;
    IDHMachPeer daemon;
    int fd = IDHMachClientOpen(IDH_MACH_SERVICE, 1000, &daemon);
    int st = 0;
    (void)waitpid(child, &st, 0);
    check(fd < 0 && errno == EACCES && !strcmp(daemon.detail, "loopback_auth"),
          "client_rejects_forged_server_welcome_hmac");
}

int main(void) {
    puts("HOST_ONLY two-tier Mach extension + real kernel loopback fallback contract test");
    char tmpl[] = "/tmp/idh-palera1n-ipc-XXXXXX";
    char *dir = mkdtemp(tmpl);
    check(dir != NULL, "create_temp_dir");
    if (dir) {
        test_rfc4231_hmac_vectors();
        test_tier1_mach_extension_and_state_guards(dir);
        test_tier2_loopback_with_real_kernel_pid_verify(dir);
        test_tier2_rejects_forged_server_welcome(dir);
        char conf[PATH_MAX];
        snprintf(conf, sizeof(conf), "%s/ipc-bootstrap.conf", dir);
        (void)unlink(conf);
        (void)rmdir(dir);
    }
    printf("SUMMARY palera1n_ipc_fallback pass=%u fail=%u\n", g_passed, g_failed);
    return g_failed ? 1 : 0;
}
