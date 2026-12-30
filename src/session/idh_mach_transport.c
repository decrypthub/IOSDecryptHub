/* Original minimal IDH-owned pathless IPC transport with two-tier sandbox
 * compatibility (self-issued per-boot Mach sandbox extensions + kernel-verified
 * loopback fallback for jailbreaks such as palera1n Rootless that do not hook
 * launchd to whitelist the cy: Mach prefix).
 *
 * Darwin only. No pathname socket, task-port mutation, launchd hooking, or
 * client-asserted identity.
 * Server trust:
 *   - Mach / Mach+Extension: root-owned launchd MachServices registration +
 *     kernel reply audit euid=0 + one-shot nonce.
 *   - Loopback fallback: root-owned privileged port (<1024 on 127.0.0.1) +
 *     per-boot 256-bit secret in root-owned 0644 file + per-connection nonce
 *     HMAC-SHA256 handshake.
 * Client trust:
 *   - Mach / Mach+Extension: kernel request audit token (euid=501, pid>1) +
 *     exact scoped executable.
 *   - Loopback fallback: kernel 4-tuple lookup via sysctl(KERN_PROC_ALL) +
 *     proc_pidinfo(PROC_PIDLISTFDS) + proc_pidfdinfo(PROC_PIDFDSOCKETINFO)
 *     requiring a unique UID 501 owner PID + exact scoped executable.
 */
#include <mach/mach.h>
#if __has_include(<servers/bootstrap.h>)
#include <servers/bootstrap.h>
#else
/* iPhoneOS SDK omits this header; exported libSystem MIG ABI is unchanged. */
extern kern_return_t bootstrap_look_up(mach_port_t,const char *,mach_port_t *);
extern kern_return_t bootstrap_check_in(mach_port_t,const char *,mach_port_t *);
#endif
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if __has_include(<sys/proc_info.h>)
#include <sys/proc_info.h>
#endif

extern int fileport_makeport(int, mach_port_t *);
extern int fileport_makefd(mach_port_t);
#include "idh_mach_transport.h"
#include "idh_mach_auth.h"

#define IDH_BOOTSTRAP_CONF_NAME "ipc-bootstrap.conf"
#define IDH_LOOPBACK_PORT_MIN 900u
#define IDH_LOOPBACK_PORT_MAX 1020u
#define IDH_LOOPBACK_HELLO_LEN 56u
#define IDH_LOOPBACK_WELCOME_LEN 40u

typedef struct { mach_msg_header_t h; uint32_t protocol; uint32_t reserved;
    uint64_t nonce[2]; } Hello;
typedef struct { mach_msg_header_t h; mach_msg_body_t body;
    mach_msg_port_descriptor_t endpoint; uint32_t protocol; uint32_t reserved;
    uint64_t nonce[2]; } Offer;
typedef union { struct { Hello m; mach_msg_audit_trailer_t trailer; } hello;
    struct { Offer m; mach_msg_audit_trailer_t trailer; } offer;
    uint64_t align; uint8_t bytes[8192]; } Receive;

/* Exact XNU 8796 (iOS 15/16/17+) ABI mirror for proc_pidinfo / proc_pidfdinfo.
 * Verified at compile time against <sys/proc_info.h> whenever building on macOS.
 */
#ifndef IDH_XNU_SOCK_MAXADDRLEN
#define IDH_XNU_SOCK_MAXADDRLEN 255
#endif
#ifndef IDH_XNU_IF_NAMESIZE
#define IDH_XNU_IF_NAMESIZE 16
#endif
#ifndef IDH_XNU_MAX_KCTL_NAME
#define IDH_XNU_MAX_KCTL_NAME 96
#endif
#define IDH_PROC_PIDLISTFDS 1
#define IDH_PROC_PIDFDSOCKETINFO 3
#define IDH_PROX_FDTYPE_SOCKET 2
#define IDH_INI_IPV4 0x1u
#define IDH_SOCKINFO_TCP 2

struct idh_proc_fdinfo {
    int32_t proc_fd;
    uint32_t proc_fdtype;
};
struct idh_proc_fileinfo {
    uint32_t fi_openflags;
    uint32_t fi_status;
    off_t fi_offset;
    int32_t fi_type;
    uint32_t fi_guardflags;
};
struct idh_vinfo_stat {
    uint32_t vst_dev;
    uint16_t vst_mode;
    uint16_t vst_nlink;
    uint64_t vst_ino;
    uid_t vst_uid;
    gid_t vst_gid;
    int64_t vst_atime;
    int64_t vst_atimensec;
    int64_t vst_mtime;
    int64_t vst_mtimensec;
    int64_t vst_ctime;
    int64_t vst_ctimensec;
    int64_t vst_birthtime;
    int64_t vst_birthtimensec;
    off_t vst_size;
    int64_t vst_blocks;
    int32_t vst_blksize;
    uint32_t vst_flags;
    uint32_t vst_gen;
    uint32_t vst_rdev;
    int64_t vst_qspare[2];
};
struct idh_in4in6_addr {
    uint32_t i46a_pad32[3];
    struct in_addr i46a_addr4;
};
struct idh_in_sockinfo {
    int insi_fport;
    int insi_lport;
    uint64_t insi_gencnt;
    uint32_t insi_flags;
    uint32_t insi_flow;
    uint8_t insi_vflag;
    uint8_t insi_ip_ttl;
    uint32_t rfu_1;
    union {
        struct idh_in4in6_addr ina_46;
        struct in6_addr ina_6;
    } insi_faddr;
    union {
        struct idh_in4in6_addr ina_46;
        struct in6_addr ina_6;
    } insi_laddr;
    struct {
        uint8_t in4_tos;
    } insi_v4;
    struct {
        uint8_t in6_hlim;
        int in6_cksum;
        uint16_t in6_ifindex;
        short in6_hops;
    } insi_v6;
};
struct idh_tcp_sockinfo {
    struct idh_in_sockinfo tcpsi_ini;
    int tcpsi_state;
    int tcpsi_timer[4];
    int tcpsi_mss;
    uint32_t tcpsi_flags;
    uint32_t rfu_1;
    uint64_t tcpsi_tp;
};
struct idh_un_sockinfo {
    uint64_t unsi_conn_so;
    uint64_t unsi_conn_pcb;
    union {
        struct sockaddr_un ua_sun;
        char ua_dummy[IDH_XNU_SOCK_MAXADDRLEN];
    } unsi_addr;
    union {
        struct sockaddr_un ua_sun;
        char ua_dummy[IDH_XNU_SOCK_MAXADDRLEN];
    } unsi_caddr;
};
struct idh_ndrv_info {
    uint32_t ndrvsi_if_family;
    uint32_t ndrvsi_if_unit;
    char ndrvsi_if_name[IDH_XNU_IF_NAMESIZE];
};
struct idh_kern_event_info {
    uint32_t kesi_vendor_code_filter;
    uint32_t kesi_class_filter;
    uint32_t kesi_subclass_filter;
};
struct idh_kern_ctl_info {
    uint32_t kcsi_id;
    uint32_t kcsi_reg_unit;
    uint32_t kcsi_flags;
    uint32_t kcsi_recvbufsize;
    uint32_t kcsi_sendbufsize;
    uint32_t kcsi_unit;
    char kcsi_name[IDH_XNU_MAX_KCTL_NAME];
};
struct idh_vsock_sockinfo {
    uint32_t local_cid;
    uint32_t local_port;
    uint32_t remote_cid;
    uint32_t remote_port;
};
struct idh_sockbuf_info {
    uint32_t sbi_cc;
    uint32_t sbi_hiwat;
    uint32_t sbi_mbcnt;
    uint32_t sbi_mbmax;
    uint32_t sbi_lowat;
    short sbi_flags;
    short sbi_timeo;
};
struct idh_socket_info {
    struct idh_vinfo_stat soi_stat;
    uint64_t soi_so;
    uint64_t soi_pcb;
    int soi_type;
    int soi_protocol;
    int soi_family;
    short soi_options;
    short soi_linger;
    short soi_state;
    short soi_qlen;
    short soi_incqlen;
    short soi_qlimit;
    short soi_timeo;
    uint16_t soi_error;
    uint32_t soi_oobmark;
    struct idh_sockbuf_info soi_rcv;
    struct idh_sockbuf_info soi_snd;
    int soi_kind;
    uint32_t rfu_1;
    union {
        struct idh_in_sockinfo pri_in;
        struct idh_tcp_sockinfo pri_tcp;
        struct idh_un_sockinfo pri_un;
        struct idh_ndrv_info pri_ndrv;
        struct idh_kern_event_info pri_kern_event;
        struct idh_kern_ctl_info pri_kern_ctl;
        struct idh_vsock_sockinfo pri_vsock;
    } soi_proto;
};
struct idh_socket_fdinfo {
    struct idh_proc_fileinfo pfi;
    struct idh_socket_info psi;
};

#if __has_include(<sys/proc_info.h>) && defined(PROC_PIDFDSOCKETINFO)
_Static_assert(sizeof(struct idh_proc_fdinfo) == sizeof(struct proc_fdinfo), "proc_fdinfo ABI size mismatch");
_Static_assert(sizeof(struct idh_socket_fdinfo) == sizeof(struct socket_fdinfo), "socket_fdinfo ABI size mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_family) == offsetof(struct socket_fdinfo, psi.soi_family), "soi_family offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_kind) == offsetof(struct socket_fdinfo, psi.soi_kind), "soi_kind offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport) == offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_fport), "insi_fport offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport) == offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport), "insi_lport offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag) == offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_vflag), "insi_vflag offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4) == offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_faddr.ina_46.i46a_addr4), "insi_faddr offset mismatch");
_Static_assert(offsetof(struct idh_socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4) == offsetof(struct socket_fdinfo, psi.soi_proto.pri_tcp.tcpsi_ini.insi_laddr.ina_46.i46a_addr4), "insi_laddr offset mismatch");
#endif

typedef struct {
    char service[128];
    char mach_ext_app[512];
    char mach_ext_sys[512];
    uint16_t loopback_port;
    uint8_t loopback_key[IDH_LOOPBACK_KEY_LEN];
    int has_loopback_key;
    pid_t daemon_pid;
} IDHBootstrapState;

/* Self-contained RFC 6234 SHA-256 + RFC 2104 HMAC-SHA256 so IPC authentication
 * never invokes CCHmac/CC_SHA256 (which IDH itself hooks in target Apps). */
typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t block[64];
    size_t block_len;
} IDHSha256Ctx;

static const uint32_t idh_sha256_k[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t idh_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static void idh_sha256_compress(IDHSha256Ctx *ctx, const uint8_t b[64]) {
    uint32_t w[64];
    for (unsigned i = 0; i < 16; i++) {
        w[i] = ((uint32_t)b[i * 4] << 24) | ((uint32_t)b[i * 4 + 1] << 16) |
               ((uint32_t)b[i * 4 + 2] << 8) | (uint32_t)b[i * 4 + 3];
    }
    for (unsigned i = 16; i < 64; i++) {
        uint32_t s0 = idh_rotr32(w[i - 15], 7) ^ idh_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = idh_rotr32(w[i - 2], 17) ^ idh_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b0 = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (unsigned i = 0; i < 64; i++) {
        uint32_t s1 = idh_rotr32(e, 6) ^ idh_rotr32(e, 11) ^ idh_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + idh_sha256_k[i] + w[i];
        uint32_t s0 = idh_rotr32(a, 2) ^ idh_rotr32(a, 13) ^ idh_rotr32(a, 22);
        uint32_t maj = (a & b0) ^ (a & c) ^ (b0 & c);
        uint32_t t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b0; b0 = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b0; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void idh_sha256_init(IDHSha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->total_len = 0;
    ctx->block_len = 0;
}

static void idh_sha256_update(IDHSha256Ctx *ctx, const uint8_t *data, size_t len) {
    ctx->total_len += len;
    while (len > 0) {
        size_t take = 64u - ctx->block_len;
        if (take > len) take = len;
        memcpy(ctx->block + ctx->block_len, data, take);
        ctx->block_len += take;
        data += take;
        len -= take;
        if (ctx->block_len == 64u) {
            idh_sha256_compress(ctx, ctx->block);
            ctx->block_len = 0;
        }
    }
}

static void idh_sha256_final(IDHSha256Ctx *ctx, uint8_t out[32]) {
    uint64_t bits = ctx->total_len * 8u;
    uint8_t pad = 0x80u;
    idh_sha256_update(ctx, &pad, 1);
    uint8_t zero = 0;
    while (ctx->block_len != 56u) idh_sha256_update(ctx, &zero, 1);
    uint8_t len_be[8];
    for (unsigned i = 0; i < 8; i++) len_be[i] = (uint8_t)(bits >> (56u - i * 8u));
    idh_sha256_update(ctx, len_be, 8);
    for (unsigned i = 0; i < 8; i++) {
        out[i * 4] = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void idh_hmac_sha256(const uint8_t *key, size_t key_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t out[32]) {
    uint8_t k0[64];
    memset(k0, 0, sizeof(k0));
    if (key_len > sizeof(k0)) {
        IDHSha256Ctx kc;
        idh_sha256_init(&kc);
        idh_sha256_update(&kc, key, key_len);
        idh_sha256_final(&kc, k0);
    } else if (key_len > 0) {
        memcpy(k0, key, key_len);
    }
    uint8_t ipad[64], opad[64];
    for (size_t i = 0; i < 64; i++) {
        ipad[i] = (uint8_t)(k0[i] ^ 0x36u);
        opad[i] = (uint8_t)(k0[i] ^ 0x5cu);
    }
    uint8_t inner[32];
    IDHSha256Ctx ctx;
    idh_sha256_init(&ctx);
    idh_sha256_update(&ctx, ipad, sizeof(ipad));
    if (msg_len > 0) idh_sha256_update(&ctx, msg, msg_len);
    idh_sha256_final(&ctx, inner);
    idh_sha256_init(&ctx);
    idh_sha256_update(&ctx, opad, sizeof(opad));
    idh_sha256_update(&ctx, inner, sizeof(inner));
    idh_sha256_final(&ctx, out);
    memset(k0, 0, sizeof(k0));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
    memset(inner, 0, sizeof(inner));
}

static int idh_ct_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0;
}

static void idh_put_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)(v >> 16);
    dst[2] = (uint8_t)(v >> 8);
    dst[3] = (uint8_t)v;
}

static uint32_t idh_get_be32(const uint8_t *src) {
    return ((uint32_t)src[0] << 24) | ((uint32_t)src[1] << 16) |
           ((uint32_t)src[2] << 8) | (uint32_t)src[3];
}

static void idh_compute_loopback_client_tag(const uint8_t key[IDH_LOOPBACK_KEY_LEN],
                                            uint32_t magic, uint32_t protocol,
                                            const uint8_t nonce[16], uint8_t out[32]) {
    uint8_t buf[10 + 4 + 4 + 16];
    memcpy(buf, "IDH-LOOP-C", 10);
    idh_put_be32(buf + 10, magic);
    idh_put_be32(buf + 14, protocol);
    memcpy(buf + 18, nonce, 16);
    idh_hmac_sha256(key, IDH_LOOPBACK_KEY_LEN, buf, sizeof(buf), out);
}

static void idh_compute_loopback_server_tag(const uint8_t key[IDH_LOOPBACK_KEY_LEN],
                                            uint32_t magic, uint32_t protocol,
                                            const uint8_t nonce[16], uint16_t port,
                                            uint8_t out[32]) {
    uint8_t buf[10 + 4 + 4 + 16 + 2];
    memcpy(buf, "IDH-LOOP-S", 10);
    idh_put_be32(buf + 10, magic);
    idh_put_be32(buf + 14, protocol);
    memcpy(buf + 18, nonce, 16);
    buf[34] = (uint8_t)(port >> 8);
    buf[35] = (uint8_t)(port & 0xffu);
    idh_hmac_sha256(key, IDH_LOOPBACK_KEY_LEN, buf, sizeof(buf), out);
}

static void (*g_internal_fd_marker)(int fd) = NULL;

static pthread_mutex_t g_transport_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_consumed_ext_daemon_pid = 0;
static int64_t g_consumed_ext_handles[2] = {-1, -1};
static pid_t g_prefer_loopback_daemon_pid = 0;
static uint16_t g_prefer_loopback_port = 0;
static uint8_t g_prefer_loopback_key[IDH_LOOPBACK_KEY_LEN];

void IDHTransportSetInternalFDMarker(void (*marker)(int fd)) {
    g_internal_fd_marker = marker;
}

static void idh_peer_note_detail(IDHMachPeer *peer, const char *detail, int err) {
    if (!peer) return;
    if (detail && detail[0]) strlcpy(peer->detail, detail, sizeof(peer->detail));
    else peer->detail[0] = '\0';
    peer->detail_errno = err;
}

static uint64_t now_ms(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}
static mach_msg_timeout_t remaining(uint64_t end) {
    uint64_t n=now_ms(); return end>n?(mach_msg_timeout_t)(end-n):0;
}
static mach_msg_option_t receive_options(void) {
    return MACH_RCV_MSG|MACH_RCV_TIMEOUT|
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0)|
        MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
}
static int kernel_peer(Receive *b, IDHMachPeer *p) {
    mach_msg_header_t *h=(mach_msg_header_t *)b;
    size_t off=(h->msgh_size+3u)&~(size_t)3u;
    if(off>sizeof(*b)-sizeof(mach_msg_audit_trailer_t)) { errno=EPROTO;return -1; }
    mach_msg_audit_trailer_t *t=(void *)(b->bytes+off);
    if(t->msgh_trailer_type!=MACH_MSG_TRAILER_FORMAT_0 ||
       t->msgh_trailer_size<sizeof(*t)) { errno=EPROTO;return -1; }
    memset(p,0,sizeof(*p));memcpy(p->audit,t->msgh_audit.val,sizeof(p->audit));
    /* Apple's audit_token_t layout: euid[1], pid[5], pidversion[7]. */
    p->euid=(uid_t)p->audit[1];p->pid=(pid_t)p->audit[5];p->pidversion=p->audit[7];
    if(p->pid<=1) { errno=EACCES;return -1; } return 0;
}
static int idh_mach_failure(kern_return_t kr) {
    errno=(kr==MACH_RCV_TIMED_OUT || kr==MACH_SEND_TIMED_OUT)?ETIMEDOUT:EIO;
    return -1;
}
static void tune(int fd,unsigned ms) {
    int one=1;struct timeval t={(time_t)(ms/1000),(suseconds_t)((ms%1000)*1000)};
    (void)fcntl(fd,F_SETFD,FD_CLOEXEC);
    (void)setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one));
    (void)setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof(t));
    (void)setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof(t));
}

static int idh_resolve_bootstrap_state_path(char *out, size_t out_size) {
#ifdef IDH_TEST_HOST_TRANSPORT
    const char *override = getenv("IDH_TEST_BOOTSTRAP_CONF");
    if (override && override[0]) {
        if (strlcpy(out, override, out_size) >= out_size) return -1;
        return 0;
    }
#endif
    Dl_info info;
    memset(&info, 0, sizeof(info));
    if (!dladdr((const void *)&idh_resolve_bootstrap_state_path, &info) || !info.dli_fname || !info.dli_fname[0]) {
        return -1;
    }
    char copy[PATH_MAX];
    if (strlcpy(copy, info.dli_fname, sizeof(copy)) >= sizeof(copy)) return -1;
    const char *marker = "/usr/lib/IOSDecryptHub/";
    char *hit = strstr(copy, marker);
    if (hit) {
        size_t dir_len = (size_t)(hit - copy) + strlen(marker);
        if (dir_len >= sizeof(copy)) return -1;
        copy[dir_len] = '\0';
#if IDH_ROOT_HIDE
        // IDH-16: RootHide .jbroot-/usr/lib/IOSDecryptHub is read-only; publish ipc-bootstrap.conf in writable jbroot /var/db/idhjd-v1/.
        char root_prefix[PATH_MAX];
        size_t prefix_len = (size_t)(hit - copy);
        if (prefix_len >= sizeof(root_prefix)) return -1;
        memcpy(root_prefix, copy, prefix_len);
        root_prefix[prefix_len] = '\0';
        int n = snprintf(out, out_size, "%s/var/db/idhjd-v1/%s", root_prefix, IDH_BOOTSTRAP_CONF_NAME);
        return (n > 0 && (size_t)n < out_size) ? 0 : -1;
#else
        int n = snprintf(out, out_size, "%s%s", copy, IDH_BOOTSTRAP_CONF_NAME);
        return (n > 0 && (size_t)n < out_size) ? 0 : -1;
#endif
    }
    /* Loader lives at ${PREFIX}/Library/MobileSubstrate/DynamicLibraries/<dylib>
     * (or ${PREFIX}/usr/lib/TweakInject/<dylib> in fixtures): strip 4 components. */
    for (int i = 0; i < 4; i++) {
        char *slash = strrchr(copy, '/');
        if (!slash) return -1;
        *slash = '\0';
    }
#if IDH_ROOT_HIDE
    int n = snprintf(out, out_size, "%s/var/db/idhjd-v1/%s", copy, IDH_BOOTSTRAP_CONF_NAME);
#else
    int n = snprintf(out, out_size, "%s/usr/lib/IOSDecryptHub/%s", copy, IDH_BOOTSTRAP_CONF_NAME);
#endif
    return (n > 0 && (size_t)n < out_size) ? 0 : -1;
}

static int idh_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int idh_decode_hex(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || strlen(hex) != out_len * 2u) return -1;
    for (size_t i = 0; i < out_len; i++) {
        int hi = idh_hex_nibble(hex[i * 2u]);
        int lo = idh_hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int idh_read_bootstrap_state(const char *expected_service, IDHBootstrapState *state) {
    memset(state, 0, sizeof(*state));
    char path[PATH_MAX];
    if (idh_resolve_bootstrap_state_path(path, sizeof(path)) != 0) {
        errno = ENOENT;
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    int saved_err = 0;
    char buf[8193];
    ssize_t nread = -1;
    if (fstat(fd, &st) != 0) {
        saved_err = errno;
        close(fd);
        errno = saved_err;
        return -1;
    }
    if (!S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 8192) {
        close(fd);
        errno = EACCES;
        return -1;
    }
#ifndef IDH_TEST_HOST_TRANSPORT
    if (st.st_uid != 0 || (st.st_mode & 0022) != 0) {
        close(fd);
        errno = EACCES;
        return -1;
    }
#else
    if ((st.st_mode & 0022) != 0) {
        close(fd);
        errno = EACCES;
        return -1;
    }
#endif
    size_t total = 0;
    while (total < (size_t)st.st_size) {
        nread = read(fd, buf + total, (size_t)st.st_size - total);
        if (nread < 0 && errno == EINTR) continue;
        if (nread <= 0) {
            saved_err = (nread < 0) ? errno : EIO;
            close(fd);
            errno = saved_err;
            return -1;
        }
        total += (size_t)nread;
    }
    close(fd);
    buf[total] = '\0';

    int version = 0;
    char *cursor = buf;
    while (cursor && *cursor) {
        char *eol = strchr(cursor, '\n');
        if (eol) *eol = '\0';
        size_t line_len = strlen(cursor);
        if (line_len > 0 && cursor[line_len - 1] == '\r') cursor[line_len - 1] = '\0';
        char *eq = strchr(cursor, '=');
        if (eq) {
            *eq = '\0';
            const char *k = cursor;
            const char *v = eq + 1;
            if (!strcmp(k, "v")) {
                version = atoi(v);
            } else if (!strcmp(k, "service")) {
                strlcpy(state->service, v, sizeof(state->service));
            } else if (!strcmp(k, "mach_ext_app")) {
                strlcpy(state->mach_ext_app, v, sizeof(state->mach_ext_app));
            } else if (!strcmp(k, "mach_ext_sys")) {
                strlcpy(state->mach_ext_sys, v, sizeof(state->mach_ext_sys));
            } else if (!strcmp(k, "daemon_pid")) {
                long p = strtol(v, NULL, 10);
                if (p > 1 && p <= INT_MAX) state->daemon_pid = (pid_t)p;
            } else if (!strcmp(k, "loopback_port")) {
                long p = strtol(v, NULL, 10);
#ifndef IDH_TEST_HOST_TRANSPORT
                if (p >= 1 && p < 1024) state->loopback_port = (uint16_t)p;
#else
                if (p >= 1 && p <= 65535) state->loopback_port = (uint16_t)p;
#endif
            } else if (!strcmp(k, "loopback_key")) {
                if (idh_decode_hex(v, state->loopback_key, sizeof(state->loopback_key)) == 0) {
                    state->has_loopback_key = 1;
                }
            }
        }
        cursor = eol ? (eol + 1) : NULL;
    }

    if (version != 1 || strcmp(state->service, expected_service) != 0) {
        memset(state, 0, sizeof(*state));
        errno = EPROTO;
        return -1;
    }
    if (!state->loopback_port || !state->has_loopback_key) {
        state->loopback_port = 0;
        state->has_loopback_key = 0;
        memset(state->loopback_key, 0, sizeof(state->loopback_key));
    }
    return 0;
}

static void *idh_lookup_sandbox_symbol(const char *symbol) {
    void *fn = dlsym(RTLD_DEFAULT, symbol);
    if (fn) return fn;
#ifndef IDH_TEST_HOST_TRANSPORT
    void *handle = dlopen("/usr/lib/system/libsystem_sandbox.dylib", RTLD_LAZY | RTLD_LOCAL);
    if (handle) fn = dlsym(handle, symbol);
#endif
    return fn;
}

static int idh_consume_mach_extensions(const IDHBootstrapState *state) {
    if (!state->mach_ext_app[0] && !state->mach_ext_sys[0]) return 0;
    typedef int64_t (*consume_fn)(const char *);
    typedef int (*release_fn)(int64_t);
    consume_fn consume = (consume_fn)idh_lookup_sandbox_symbol("sandbox_extension_consume");
    release_fn release = (release_fn)idh_lookup_sandbox_symbol("sandbox_extension_release");
    if (!consume) return 0;

    int consumed_any = 0;
    pthread_mutex_lock(&g_transport_cache_lock);
    if (g_consumed_ext_daemon_pid != 0 && state->daemon_pid != 0 &&
        g_consumed_ext_daemon_pid == state->daemon_pid &&
        (g_consumed_ext_handles[0] >= 0 || g_consumed_ext_handles[1] >= 0)) {
        consumed_any = 1;
        pthread_mutex_unlock(&g_transport_cache_lock);
        return consumed_any;
    }
    for (int i = 0; i < 2; i++) {
        if (g_consumed_ext_handles[i] >= 0) {
            if (release) (void)release(g_consumed_ext_handles[i]);
            g_consumed_ext_handles[i] = -1;
        }
    }
    const char *tokens[2] = {state->mach_ext_app, state->mach_ext_sys};
    for (int i = 0; i < 2; i++) {
        if (tokens[i][0]) {
            int64_t h = consume(tokens[i]);
            if (h >= 0) {
                g_consumed_ext_handles[i] = h;
                consumed_any = 1;
            }
        }
    }
    g_consumed_ext_daemon_pid = state->daemon_pid;
    pthread_mutex_unlock(&g_transport_cache_lock);
    return consumed_any;
}

static int idh_wait_fd(int fd, short events, uint64_t end) {
    for (;;) {
        mach_msg_timeout_t rem = remaining(end);
        if (!rem) { errno = ETIMEDOUT; return -1; }
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = events;
        pfd.revents = 0;
        int rc = poll(&pfd, 1, (int)rem);
        if (rc < 0 && errno == EINTR) continue;
        if (rc == 0) { errno = ETIMEDOUT; return -1; }
        if (rc < 0) return -1;
        if (pfd.revents & (events | POLLHUP)) return 0;
        errno = (pfd.revents & POLLNVAL) ? EBADF : EIO;
        return -1;
    }
}

static int idh_fd_transfer_all(int fd, void *buf, size_t len, int sending, uint64_t end) {
    size_t off = 0;
    while (off < len) {
        if (idh_wait_fd(fd, sending ? POLLOUT : POLLIN, end) != 0) return -1;
        char *p = (char *)buf + off;
        ssize_t n = sending ? send(fd, p, len - off, MSG_DONTWAIT)
                            : recv(fd, p, len - off, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) {
            if (n == 0) errno = ECONNRESET;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int idh_loopback_client_open(uint16_t port, const uint8_t key[IDH_LOOPBACK_KEY_LEN],
                                    pid_t daemon_pid, unsigned ms, uint64_t end,
                                    IDHMachPeer *daemon) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        int err = errno;
        idh_peer_note_detail(daemon, "loopback_socket", err);
        errno = err;
        return -1;
    }
    /* Mark before connect() so Agent network hooks never capture IDH IPC. */
    if (g_internal_fd_marker) g_internal_fd_marker(fd);
    int one = 1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        int err = errno;
        close(fd);
        idh_peer_note_detail(daemon, "loopback_fcntl", err);
        errno = err;
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && (errno == EINPROGRESS || errno == EWOULDBLOCK)) {
        if (idh_wait_fd(fd, POLLOUT, end) == 0) {
            int so_err = 0;
            socklen_t so_len = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0) {
                if (so_err == 0) rc = 0;
                else errno = so_err;
            }
        }
    }
    if (rc != 0) {
        int err = errno;
        close(fd);
        idh_peer_note_detail(daemon, "loopback_connect", err);
        errno = err;
        return -1;
    }

    uint8_t nonce[16];
    arc4random_buf(nonce, sizeof(nonce));
    uint8_t hello[IDH_LOOPBACK_HELLO_LEN];
    idh_put_be32(hello, IDH_LOOPBACK_HELLO_MAGIC);
    idh_put_be32(hello + 4, IDH_MACH_PROTOCOL);
    memcpy(hello + 8, nonce, sizeof(nonce));
    idh_compute_loopback_client_tag(key, IDH_LOOPBACK_HELLO_MAGIC, IDH_MACH_PROTOCOL, nonce, hello + 24);
    if (idh_fd_transfer_all(fd, hello, sizeof(hello), 1, end) != 0) {
        int err = errno;
        close(fd);
        idh_peer_note_detail(daemon, "loopback_hello", err);
        errno = err;
        return -1;
    }

    uint8_t welcome[IDH_LOOPBACK_WELCOME_LEN];
    if (idh_fd_transfer_all(fd, welcome, sizeof(welcome), 0, end) != 0) {
        int err = errno;
        close(fd);
        idh_peer_note_detail(daemon, "loopback_welcome", err);
        errno = err;
        return -1;
    }
    uint32_t wmagic = idh_get_be32(welcome);
    uint32_t wproto = idh_get_be32(welcome + 4);
    uint8_t expected_tag[32];
    idh_compute_loopback_server_tag(key, IDH_LOOPBACK_WELCOME_MAGIC, IDH_MACH_PROTOCOL, nonce, port, expected_tag);
    if (wmagic != IDH_LOOPBACK_WELCOME_MAGIC || wproto != IDH_MACH_PROTOCOL ||
        !idh_ct_equal(welcome + 8, expected_tag, sizeof(expected_tag))) {
        close(fd);
        idh_peer_note_detail(daemon, "loopback_auth", EACCES);
        errno = EACCES;
        return -1;
    }

    (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    tune(fd, ms);
    memset(daemon, 0, sizeof(*daemon));
    daemon->euid = 0;
    daemon->pid = daemon_pid;
    daemon->audit[1] = 0;
    daemon->audit[5] = (uint32_t)daemon_pid;
    daemon->transport = IDH_TRANSPORT_LOOPBACK;
    return fd;
}

/* Own root launchd job calls this. No bootstrap_register or reserved task port. */
mach_port_t IDHMachCheckIn(const char *service) {
    mach_port_t bp=MACH_PORT_NULL,rx=MACH_PORT_NULL;
    kern_return_t kr=task_get_bootstrap_port(mach_task_self(),&bp);
    if(kr==KERN_SUCCESS)kr=bootstrap_check_in(bp,(char *)service,&rx);
    if(bp!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),bp);
    if(kr!=KERN_SUCCESS) { fprintf(stderr,"checkin kr=%d %s\n",kr,mach_error_string(kr));return MACH_PORT_NULL; }
    return rx;
}

/* Run only on background worker. Return a connected fd, never a named socket. */
int IDHMachClientOpen(const char *service,unsigned ms,IDHMachPeer *daemon) {
    mach_port_t bp=MACH_PORT_NULL,server=MACH_PORT_NULL,reply=MACH_PORT_NULL;
    kern_return_t kr=KERN_SUCCESS;int fd=-1;Receive b;Hello req;uint64_t end=now_ms()+ms;
    const char *stage="bootstrap_port";
    uint32_t used_transport=IDH_TRANSPORT_MACH;
    if(!ms || ms>2000 || !daemon){errno=EINVAL;return -1;}
    memset(daemon, 0, sizeof(*daemon));
    memset(&req,0,sizeof(req));memset(&b,0,sizeof(b));

    /* Fast path: if this process already proved Mach (including extensions) is
     * denied by sandbox for the current daemon instance, skip repeated kernel
     * sandbox deny logs and connect via the authenticated loopback endpoint. */
    pid_t cached_pid = 0;
    uint16_t cached_port = 0;
    uint8_t cached_key[IDH_LOOPBACK_KEY_LEN];
    pthread_mutex_lock(&g_transport_cache_lock);
    if (g_prefer_loopback_daemon_pid > 0 && g_prefer_loopback_port > 0) {
        cached_pid = g_prefer_loopback_daemon_pid;
        cached_port = g_prefer_loopback_port;
        memcpy(cached_key, g_prefer_loopback_key, sizeof(cached_key));
    }
    pthread_mutex_unlock(&g_transport_cache_lock);
    if (cached_pid > 0 && cached_port > 0) {
        fd = idh_loopback_client_open(cached_port, cached_key, cached_pid, ms, end, daemon);
        memset(cached_key, 0, sizeof(cached_key));
        if (fd >= 0) return fd;
        /* Daemon may have restarted with a fresh port/key; invalidate cache and re-probe. */
        pthread_mutex_lock(&g_transport_cache_lock);
        if (g_prefer_loopback_daemon_pid == cached_pid) {
            g_prefer_loopback_daemon_pid = 0;
            g_prefer_loopback_port = 0;
            memset(g_prefer_loopback_key, 0, sizeof(g_prefer_loopback_key));
        }
        pthread_mutex_unlock(&g_transport_cache_lock);
        if (!remaining(end)) { errno = ETIMEDOUT; return -1; }
        idh_peer_note_detail(daemon, NULL, 0);
    }

    kr=task_get_bootstrap_port(mach_task_self(),&bp);if(kr!=KERN_SUCCESS)goto fail;
    stage="bootstrap_lookup";kr=bootstrap_look_up(bp,(char *)service,&server);
    if(kr!=KERN_SUCCESS) {
        IDHBootstrapState state;
        int state_rc = idh_read_bootstrap_state(service, &state);
        if (state_rc == 0) {
            /* Tier 1: consume per-boot Mach sandbox extensions issued by root idhjd. */
            if (idh_consume_mach_extensions(&state)) {
                kr = bootstrap_look_up(bp, (char *)service, &server);
                if (kr == KERN_SUCCESS) {
                    used_transport = IDH_TRANSPORT_MACH_EXT;
                }
            }
            /* Tier 2: if Seatbelt profile still rejects Mach lookup, fall back to
             * root-privileged loopback TCP with bidirectional HMAC + kernel PID verify. */
            if (kr != KERN_SUCCESS && state.loopback_port > 0 && state.has_loopback_key) {
                if (!remaining(end)) {
                    idh_peer_note_detail(daemon, "loopback_budget", ETIMEDOUT);
                    memset(&state, 0, sizeof(state));
                    errno = ETIMEDOUT;
                    goto done;
                }
                fd = idh_loopback_client_open(state.loopback_port, state.loopback_key,
                                              state.daemon_pid, ms, end, daemon);
                if (fd >= 0) {
                    pthread_mutex_lock(&g_transport_cache_lock);
                    g_prefer_loopback_daemon_pid = state.daemon_pid;
                    g_prefer_loopback_port = state.loopback_port;
                    memcpy(g_prefer_loopback_key, state.loopback_key, sizeof(g_prefer_loopback_key));
                    pthread_mutex_unlock(&g_transport_cache_lock);
                    memset(&state, 0, sizeof(state));
                    goto done;
                }
                memset(&state, 0, sizeof(state));
                goto done;
            }
            if (kr != KERN_SUCCESS) {
                idh_peer_note_detail(daemon, "mach_ext_denied", (int)kr);
            }
            memset(&state, 0, sizeof(state));
        } else {
            int err = errno;
            if (err != ENOENT) idh_peer_note_detail(daemon, "bootstrap_state", err);
        }
        if (kr != KERN_SUCCESS) goto fail;
    }
    stage="reply_port";kr=mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&reply);if(kr!=KERN_SUCCESS)goto fail;
    req.h.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND,MACH_MSG_TYPE_MAKE_SEND_ONCE);
    req.h.msgh_size=sizeof(req);req.h.msgh_remote_port=server;req.h.msgh_local_port=reply;req.h.msgh_id=IDH_MACH_MSG;
    req.protocol=IDH_MACH_PROTOCOL;arc4random_buf(req.nonce,sizeof(req.nonce));
    if(!remaining(end)){errno=ETIMEDOUT;goto done;}
    stage="hello_send";kr=mach_msg(&req.h,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(req),0,MACH_PORT_NULL,remaining(end),MACH_PORT_NULL);
    if(kr!=KERN_SUCCESS)goto fail;
    if(!remaining(end)){errno=ETIMEDOUT;goto done;}
    stage="offer_receive";kr=mach_msg((mach_msg_header_t *)&b,receive_options(),0,sizeof(b),reply,remaining(end),MACH_PORT_NULL);
    if(kr!=KERN_SUCCESS)goto fail;
    if(b.offer.m.h.msgh_size!=sizeof(Offer) || b.offer.m.h.msgh_id!=IDH_MACH_MSG+1 ||
       !(b.offer.m.h.msgh_bits&MACH_MSGH_BITS_COMPLEX) ||
       b.offer.m.body.msgh_descriptor_count!=1 ||
       b.offer.m.endpoint.type!=MACH_MSG_PORT_DESCRIPTOR ||
       b.offer.m.endpoint.disposition!=MACH_MSG_TYPE_PORT_SEND ||
       b.offer.m.protocol!=IDH_MACH_PROTOCOL ||
       !idh_nonce_equal(b.offer.m.nonce,req.nonce) ||
       kernel_peer(&b,daemon)<0 || !idh_auth_daemon_witness(daemon->audit)) {
        errno=EACCES;mach_msg_destroy((mach_msg_header_t *)&b);goto done;
    }
    daemon->transport = used_transport;
    fd=fileport_makefd(b.offer.m.endpoint.name);
    /* makefd retains the file; destroy precisely the received descriptor right. */
    mach_msg_destroy((mach_msg_header_t *)&b);
    if(fd>=0)tune(fd,ms);
    goto done;
fail:
    fprintf(stderr,"client stage=%s mach kr=%d %s\n",stage,kr,mach_error_string(kr));idh_mach_failure(kr);
done:
    if(reply!=MACH_PORT_NULL)mach_port_mod_refs(mach_task_self(),reply,MACH_PORT_RIGHT_RECEIVE,-1);
    if(server!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),server);
    if(bp!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),bp);
    return fd;
}

/* Only kernel-authenticated UID501 receives a connection capability. The daemon
 * resolves the executable from this audit PID and applies its existing business
 * mode/scope/build/generation gates before executing any requested operation.
 * Socketpair creator credentials are NOT App identity. */
int IDHMachServerAccept(mach_port_t rx,unsigned ms,IDHMachPeer *app) {
    Receive b;Offer reply;int pair[2]={-1,-1};mach_port_t wrapper=MACH_PORT_NULL;
    kern_return_t kr;int result=-1;
    typedef int (*proc_path_fn)(int,void *,uint32_t);
    proc_path_fn path=(proc_path_fn)dlsym(RTLD_DEFAULT,"proc_pidpath");
    if(geteuid()!=0 || !app || !path){errno=EACCES;return -1;}
    memset(&b,0,sizeof(b));memset(&reply,0,sizeof(reply));
    kr=mach_msg((mach_msg_header_t *)&b,receive_options(),0,sizeof(b),rx,ms,MACH_PORT_NULL);
    if(kr!=KERN_SUCCESS)return idh_mach_failure(kr);
    if(b.hello.m.h.msgh_size!=sizeof(Hello) || b.hello.m.h.msgh_id!=IDH_MACH_MSG ||
       (b.hello.m.h.msgh_bits&MACH_MSGH_BITS_COMPLEX) ||
       MACH_MSGH_BITS_REMOTE(b.hello.m.h.msgh_bits)!=MACH_MSG_TYPE_PORT_SEND_ONCE ||
       b.hello.m.protocol!=IDH_MACH_PROTOCOL || kernel_peer(&b,app)<0 || app->euid!=501 ||
       path(app->pid,app->executable,sizeof(app->executable))<=0 ||
       strstr(app->executable,".xpc/") || strstr(app->executable,".appex/")) {errno=EACCES;goto done;}
    app->transport = IDH_TRANSPORT_MACH;
    if(socketpair(AF_UNIX,SOCK_STREAM,0,pair)<0)goto done;
    tune(pair[0],ms);tune(pair[1],ms);
    if(fileport_makeport(pair[1],&wrapper)<0)goto done;
    close(pair[1]);pair[1]=-1;
    reply.h.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_MOVE_SEND_ONCE,0)|MACH_MSGH_BITS_COMPLEX;
    reply.h.msgh_size=sizeof(reply);reply.h.msgh_remote_port=b.hello.m.h.msgh_remote_port;
    reply.h.msgh_id=IDH_MACH_MSG+1;reply.body.msgh_descriptor_count=1;
    reply.endpoint.name=wrapper;reply.endpoint.disposition=MACH_MSG_TYPE_COPY_SEND;
    reply.endpoint.type=MACH_MSG_PORT_DESCRIPTOR;reply.protocol=IDH_MACH_PROTOCOL;
    memcpy(reply.nonce,b.hello.m.nonce,sizeof(reply.nonce));
    kr=mach_msg(&reply.h,MACH_SEND_MSG|MACH_SEND_TIMEOUT,sizeof(reply),0,MACH_PORT_NULL,ms,MACH_PORT_NULL);
    if(kr!=KERN_SUCCESS){idh_mach_failure(kr);goto done;}
    b.hello.m.h.msgh_remote_port=MACH_PORT_NULL; /* send-once consumed */
    result=pair[0];pair[0]=-1;
done:
    if(wrapper!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),wrapper);
    if(pair[0]>=0)close(pair[0]);if(pair[1]>=0)close(pair[1]);
    mach_msg_destroy((mach_msg_header_t *)&b);
    return result;
}

int IDHLoopbackServerListen(IDHLoopbackServer *server) {
    if (!server) { errno = EINVAL; return -1; }
    memset(server, 0, sizeof(*server));
    server->listen_fd = -1;
#ifndef IDH_TEST_HOST_TRANSPORT
    if (geteuid() != 0) { errno = EACCES; return -1; }
#endif
    int fd = -1;
    uint16_t bound_port = 0;
#ifndef IDH_TEST_HOST_TRANSPORT
    for (uint16_t candidate = IDH_LOOPBACK_PORT_MIN; candidate <= IDH_LOOPBACK_PORT_MAX; candidate++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) return -1;
        int yes = 1;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(fd, 16) == 0) {
            bound_port = candidate;
            break;
        }
        close(fd);
        fd = -1;
    }
#else
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd >= 0) {
        int yes = 1;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t alen = sizeof(addr);
        if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0 &&
            listen(fd, 16) == 0 &&
            getsockname(fd, (struct sockaddr *)&addr, &alen) == 0) {
            bound_port = ntohs(addr.sin_port);
        } else {
            close(fd);
            fd = -1;
        }
    }
#endif
    if (fd < 0 || !bound_port) { errno = EADDRINUSE; return -1; }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        int err = errno;
        close(fd);
        errno = err;
        return -1;
    }
    server->listen_fd = fd;
    server->port = bound_port;
    arc4random_buf(server->key, sizeof(server->key));
    return 0;
}

#ifndef IDH_TEST_LOOPBACK_PEER_RESOLVER
static int idh_resolve_loopback_peer_kernel(uint16_t peer_port_net, uint16_t local_port_net,
                                            IDHMachPeer *app) {
    typedef int (*proc_pidinfo_fn)(int, int, uint64_t, void *, int);
    typedef int (*proc_pidfdinfo_fn)(int, int, int, void *, int);
    typedef int (*proc_path_fn)(int, void *, uint32_t);
    proc_pidinfo_fn pinfo = (proc_pidinfo_fn)dlsym(RTLD_DEFAULT, "proc_pidinfo");
    proc_pidfdinfo_fn pfdinfo = (proc_pidfdinfo_fn)dlsym(RTLD_DEFAULT, "proc_pidfdinfo");
    proc_path_fn ppath = (proc_path_fn)dlsym(RTLD_DEFAULT, "proc_pidpath");
    if (!pinfo || !pfdinfo || !ppath) { errno = ENOSYS; return -1; }

    uint32_t loopback_net = htonl(INADDR_LOOPBACK);
    pid_t self_pid = getpid();
    pid_t matched_pid = 0;
    uid_t matched_uid = 0;
    int matches = 0;

    // IDH-16: fast-path check recently verified loopback client PIDs before scanning KERN_PROC_ALL!
    static pthread_mutex_t s_pid_cache_lock = PTHREAD_MUTEX_INITIALIZER;
    static pid_t s_pid_cache[32];
    static uid_t s_uid_cache[32];
    static unsigned s_pid_cache_count = 0;
    pid_t cached_pids[32];
    uid_t cached_uids[32];
    unsigned n_cached = 0;
    pthread_mutex_lock(&s_pid_cache_lock);
    n_cached = s_pid_cache_count;
    if (n_cached > 32) n_cached = 32;
    for (unsigned ci = 0; ci < n_cached; ci++) {
        cached_pids[ci] = s_pid_cache[ci];
        cached_uids[ci] = s_uid_cache[ci];
    }
    pthread_mutex_unlock(&s_pid_cache_lock);

    for (unsigned ci = 0; ci < n_cached; ci++) {
        pid_t pid = cached_pids[ci];
        if (pid <= 1 || pid == self_pid) continue;
        int fd_bytes = pinfo(pid, IDH_PROC_PIDLISTFDS, 0, NULL, 0);
        if (fd_bytes <= 0) continue;
        size_t alloc_bytes = (size_t)fd_bytes + 16u * sizeof(struct idh_proc_fdinfo);
        struct idh_proc_fdinfo *fds = (struct idh_proc_fdinfo *)malloc(alloc_bytes);
        if (!fds) continue;
        int got = pinfo(pid, IDH_PROC_PIDLISTFDS, 0, fds, (int)alloc_bytes);
        if (got > 0) {
            size_t nfds = (size_t)got / sizeof(struct idh_proc_fdinfo);
            for (size_t j = 0; j < nfds; j++) {
                if (fds[j].proc_fdtype != IDH_PROX_FDTYPE_SOCKET) continue;
                union { struct idh_socket_fdinfo info; uint8_t pad[1024]; } sbuf;
                memset(&sbuf, 0, sizeof(sbuf));
                int sn = pfdinfo(pid, fds[j].proc_fd, IDH_PROC_PIDFDSOCKETINFO, &sbuf, (int)sizeof(sbuf));
                if (sn < (int)sizeof(struct idh_socket_fdinfo)) continue;
                const struct idh_socket_info *si = &sbuf.info.psi;
                if (si->soi_family != AF_INET || si->soi_kind != IDH_SOCKINFO_TCP) continue;
                const struct idh_in_sockinfo *ini = &si->soi_proto.pri_tcp.tcpsi_ini;
                if (!(ini->insi_vflag & IDH_INI_IPV4)) continue;
                if (ini->insi_laddr.ina_46.i46a_addr4.s_addr != loopback_net ||
                    ini->insi_faddr.ina_46.i46a_addr4.s_addr != loopback_net) continue;
                if ((uint16_t)ini->insi_lport == peer_port_net &&
                    (uint16_t)ini->insi_fport == local_port_net) {
                    matched_pid = pid;
                    matched_uid = cached_uids[ci];
                    matches = 1;
                    break;
                }
            }
        }
        free(fds);
        if (matches == 1) break;
    }

    if (matches == 0) {
    int mib[3] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL};
    size_t proc_bytes = 0;
    if (sysctl(mib, 3, NULL, &proc_bytes, NULL, 0) != 0 || proc_bytes < sizeof(struct kinfo_proc)) {
        errno = EACCES;
        return -1;
    }
    proc_bytes += proc_bytes / 4u + 16u * sizeof(struct kinfo_proc);
    struct kinfo_proc *procs = (struct kinfo_proc *)malloc(proc_bytes);
    if (!procs) { errno = ENOMEM; return -1; }
    if (sysctl(mib, 3, procs, &proc_bytes, NULL, 0) != 0) {
        free(procs);
        errno = EACCES;
        return -1;
    }
    size_t count = proc_bytes / sizeof(struct kinfo_proc);

    for (size_t i = 0; i < count; i++) {
        pid_t pid = procs[i].kp_proc.p_pid;
        uid_t euid = procs[i].kp_eproc.e_ucred.cr_uid;
        if (pid <= 1 || pid == self_pid) continue;
#ifndef IDH_TEST_HOST_TRANSPORT
        if (euid != 501) continue;
#else
        if (euid != geteuid() && euid != 501) continue;
#endif
        int fd_bytes = pinfo(pid, IDH_PROC_PIDLISTFDS, 0, NULL, 0);
        if (fd_bytes <= 0) continue;
        size_t alloc_bytes = (size_t)fd_bytes + 16u * sizeof(struct idh_proc_fdinfo);
        struct idh_proc_fdinfo *fds = (struct idh_proc_fdinfo *)malloc(alloc_bytes);
        if (!fds) continue;
        int got = pinfo(pid, IDH_PROC_PIDLISTFDS, 0, fds, (int)alloc_bytes);
        if (got > 0) {
            size_t nfds = (size_t)got / sizeof(struct idh_proc_fdinfo);
            for (size_t j = 0; j < nfds; j++) {
                if (fds[j].proc_fdtype != IDH_PROX_FDTYPE_SOCKET) continue;
                union {
                    struct idh_socket_fdinfo info;
                    uint8_t pad[1024];
                } sbuf;
                memset(&sbuf, 0, sizeof(sbuf));
                int sn = pfdinfo(pid, fds[j].proc_fd, IDH_PROC_PIDFDSOCKETINFO,
                                 &sbuf, (int)sizeof(sbuf));
                if (sn < (int)sizeof(struct idh_socket_fdinfo)) continue;
                const struct idh_socket_info *si = &sbuf.info.psi;
                if (si->soi_family != AF_INET || si->soi_kind != IDH_SOCKINFO_TCP) continue;
                const struct idh_in_sockinfo *ini = &si->soi_proto.pri_tcp.tcpsi_ini;
                if (!(ini->insi_vflag & IDH_INI_IPV4)) continue;
                if (ini->insi_laddr.ina_46.i46a_addr4.s_addr != loopback_net ||
                    ini->insi_faddr.ina_46.i46a_addr4.s_addr != loopback_net) continue;
                if ((uint16_t)ini->insi_lport == peer_port_net &&
                    (uint16_t)ini->insi_fport == local_port_net) {
                    matched_pid = pid;
                    matched_uid = euid;
                    matches++;
                    break;
                }
            }
        }
        free(fds);
        if (matches > 1) break;
    }
    free(procs);
    }
    if (matches != 1 || matched_pid <= 1) { errno = EACCES; return -1; }
    // Record matched PID in MRU cache
    pthread_mutex_lock(&s_pid_cache_lock);
    int found_slot = -1;
    for (unsigned ci = 0; ci < s_pid_cache_count && ci < 32; ci++) {
        if (s_pid_cache[ci] == matched_pid) { found_slot = (int)ci; break; }
    }
    if (found_slot < 0) {
        if (s_pid_cache_count < 32) {
            s_pid_cache[s_pid_cache_count] = matched_pid;
            s_uid_cache[s_pid_cache_count] = matched_uid;
            s_pid_cache_count++;
        } else {
            memmove(s_pid_cache, s_pid_cache + 1, 31 * sizeof(pid_t));
            memmove(s_uid_cache, s_uid_cache + 1, 31 * sizeof(uid_t));
            s_pid_cache[31] = matched_pid;
            s_uid_cache[31] = matched_uid;
        }
    } else {
        s_uid_cache[found_slot] = matched_uid;
    }
    pthread_mutex_unlock(&s_pid_cache_lock);
    memset(app, 0, sizeof(*app));
    app->pid = matched_pid;
    app->euid = matched_uid;
    app->audit[1] = (uint32_t)matched_uid;
    app->audit[5] = (uint32_t)matched_pid;
    app->transport = IDH_TRANSPORT_LOOPBACK;
    if (ppath(matched_pid, app->executable, sizeof(app->executable)) <= 0 ||
        strstr(app->executable, ".xpc/") || strstr(app->executable, ".appex/")) {
        errno = EACCES;
        return -1;
    }
    return 0;
}
#endif

int IDHLoopbackServerVerifyClient(const IDHLoopbackServer *server, int client_fd,
                                  unsigned timeout_ms, IDHMachPeer *app) {
    if (!server || server->listen_fd < 0 || !server->port || client_fd < 0 || !timeout_ms || !app) {
        errno = EINVAL;
        return -1;
    }
#ifndef IDH_TEST_HOST_TRANSPORT
    if (geteuid() != 0) { errno = EACCES; return -1; }
#endif
    struct sockaddr_in peer_addr, local_addr;
    socklen_t plen = sizeof(peer_addr), llen = sizeof(local_addr);
    memset(&peer_addr, 0, sizeof(peer_addr));
    memset(&local_addr, 0, sizeof(local_addr));
    if (getpeername(client_fd, (struct sockaddr *)&peer_addr, &plen) != 0 ||
        getsockname(client_fd, (struct sockaddr *)&local_addr, &llen) != 0 ||
        peer_addr.sin_family != AF_INET || local_addr.sin_family != AF_INET ||
        peer_addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        local_addr.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        local_addr.sin_port != htons(server->port)) {
        errno = EACCES;
        return -1;
    }

    uint64_t end = now_ms() + timeout_ms;
    uint8_t hello[IDH_LOOPBACK_HELLO_LEN];
    if (idh_fd_transfer_all(client_fd, hello, sizeof(hello), 0, end) != 0) return -1;
    uint32_t magic = idh_get_be32(hello);
    uint32_t proto = idh_get_be32(hello + 4);
    const uint8_t *nonce = hello + 8;
    uint8_t expected_client_tag[32];
    idh_compute_loopback_client_tag(server->key, IDH_LOOPBACK_HELLO_MAGIC, IDH_MACH_PROTOCOL, nonce, expected_client_tag);
    if (magic != IDH_LOOPBACK_HELLO_MAGIC || proto != IDH_MACH_PROTOCOL ||
        !idh_ct_equal(hello + 24, expected_client_tag, sizeof(expected_client_tag))) {
        errno = EACCES;
        return -1;
    }

#ifdef IDH_TEST_LOOPBACK_PEER_RESOLVER
    if (IDH_TEST_LOOPBACK_PEER_RESOLVER(peer_addr.sin_port, local_addr.sin_port, app) != 0) return -1;
#else
    if (idh_resolve_loopback_peer_kernel(peer_addr.sin_port, local_addr.sin_port, app) != 0) return -1;
#endif

    uint8_t welcome[IDH_LOOPBACK_WELCOME_LEN];
    idh_put_be32(welcome, IDH_LOOPBACK_WELCOME_MAGIC);
    idh_put_be32(welcome + 4, IDH_MACH_PROTOCOL);
    idh_compute_loopback_server_tag(server->key, IDH_LOOPBACK_WELCOME_MAGIC, IDH_MACH_PROTOCOL,
                                    nonce, server->port, welcome + 8);
    if (idh_fd_transfer_all(client_fd, welcome, sizeof(welcome), 1, end) != 0) return -1;
    return 0;
}

int IDHMachPublishBootstrapState(const char *service, const IDHLoopbackServer *loopback) {
    if (!service || !service[0]) { errno = EINVAL; return -1; }
#ifndef IDH_TEST_HOST_TRANSPORT
    if (geteuid() != 0) { errno = EACCES; return -1; }
#endif
    char path[PATH_MAX];
    if (idh_resolve_bootstrap_state_path(path, sizeof(path)) != 0) {
        errno = ENOENT;
        return -1;
    }

    typedef char *(*issue_mach_fn)(const char *, const char *, uint32_t);
    issue_mach_fn issue = (issue_mach_fn)idh_lookup_sandbox_symbol("sandbox_extension_issue_mach");
    char *ext_app = NULL;
    char *ext_sys = NULL;
    if (issue) {
        ext_app = issue("com.apple.app-sandbox.mach", service, 0);
        ext_sys = issue("com.apple.security.exception.mach-lookup.global-name", service, 0);
    }

    char hex_key[IDH_LOOPBACK_KEY_LEN * 2u + 1u];
    hex_key[0] = '\0';
    uint16_t port = 0;
    if (loopback && loopback->listen_fd >= 0 && loopback->port > 0) {
        port = loopback->port;
        static const char digits[] = "0123456789abcdef";
        for (size_t i = 0; i < IDH_LOOPBACK_KEY_LEN; i++) {
            hex_key[i * 2u] = digits[(loopback->key[i] >> 4) & 0xfu];
            hex_key[i * 2u + 1u] = digits[loopback->key[i] & 0xfu];
        }
        hex_key[IDH_LOOPBACK_KEY_LEN * 2u] = '\0';
    }

    char payload[4096];
    int plen = snprintf(payload, sizeof(payload),
                        "v=1\nservice=%s\ndaemon_pid=%d\n",
                        service, (int)getpid());
    if (plen <= 0 || (size_t)plen >= sizeof(payload)) {
        free(ext_app); free(ext_sys);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (ext_app && ext_app[0] && !strpbrk(ext_app, "\r\n")) {
        int add = snprintf(payload + plen, sizeof(payload) - (size_t)plen, "mach_ext_app=%s\n", ext_app);
        if (add > 0 && (size_t)(plen + add) < sizeof(payload)) plen += add;
    }
    if (ext_sys && ext_sys[0] && !strpbrk(ext_sys, "\r\n")) {
        int add = snprintf(payload + plen, sizeof(payload) - (size_t)plen, "mach_ext_sys=%s\n", ext_sys);
        if (add > 0 && (size_t)(plen + add) < sizeof(payload)) plen += add;
    }
    if (port > 0 && hex_key[0]) {
        int add = snprintf(payload + plen, sizeof(payload) - (size_t)plen,
                           "loopback_port=%u\nloopback_key=%s\n",
                           (unsigned)port, hex_key);
        if (add > 0 && (size_t)(plen + add) < sizeof(payload)) plen += add;
    }
    free(ext_app);
    free(ext_sys);

    char tmp[PATH_MAX];
    char parent[PATH_MAX];
    strlcpy(parent, path, sizeof(parent));
    char *last_slash = strrchr(parent, '/');
    if (last_slash && last_slash != parent) {
        *last_slash = '\0';
        (void)mkdir(parent, 0755);
        (void)chmod(parent, 0755);
    }
    int tlen = snprintf(tmp, sizeof(tmp), "%s.tmp.%d", path, (int)getpid());
    if (tlen <= 0 || (size_t)tlen >= sizeof(tmp)) { errno = ENAMETOOLONG; return -1; }
    (void)unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    /* Override idhjd's umask(0077) so sandboxed UID 501 Apps can read this file. */
    if (fchmod(fd, 0644) != 0) {
        int err = errno;
        close(fd);
        (void)unlink(tmp);
        errno = err;
        return -1;
    }
    size_t off = 0;
    while (off < (size_t)plen) {
        ssize_t w = write(fd, payload + off, (size_t)plen - off);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) {
            int err = (w < 0) ? errno : EIO;
            close(fd);
            (void)unlink(tmp);
            errno = err;
            return -1;
        }
        off += (size_t)w;
    }
    (void)fsync(fd);
    close(fd);
    if (rename(tmp, path) != 0) {
        int err = errno;
        (void)unlink(tmp);
        errno = err;
        return -1;
    }
    return 0;
}
