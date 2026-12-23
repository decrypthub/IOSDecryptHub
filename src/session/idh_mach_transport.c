/* Original minimal IDH-owned pathless IPC probe, not a Frida source copy.
 * Darwin only. No pathname socket, task-port mutation, sandbox grant or re-sign.
 * Server trust: root-owned launchd MachServices registration + kernel reply euid0.
 * Client trust: kernel request audit token + exact scoped executable. Production
 * adapter retains its existing mode/build/process-generation/scope gates.
 */
#include <mach/mach.h>
#if __has_include(<servers/bootstrap.h>)
#include <servers/bootstrap.h>
#else
/* iPhoneOS SDK omits this header; exported libSystem MIG ABI is unchanged. */
extern kern_return_t bootstrap_look_up(mach_port_t,const char *,mach_port_t *);
extern kern_return_t bootstrap_check_in(mach_port_t,const char *,mach_port_t *);
#endif
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

extern int fileport_makeport(int, mach_port_t *);
extern int fileport_makefd(mach_port_t);
#include "idh_mach_transport.h"
#include "idh_mach_auth.h"
typedef struct { mach_msg_header_t h; uint32_t protocol; uint32_t reserved;
    uint64_t nonce[2]; } Hello;
typedef struct { mach_msg_header_t h; mach_msg_body_t body;
    mach_msg_port_descriptor_t endpoint; uint32_t protocol; uint32_t reserved;
    uint64_t nonce[2]; } Offer;
typedef union { struct { Hello m; mach_msg_audit_trailer_t trailer; } hello;
    struct { Offer m; mach_msg_audit_trailer_t trailer; } offer;
    uint64_t align; uint8_t bytes[8192]; } Receive;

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
    kern_return_t kr;int fd=-1;Receive b;Hello req;uint64_t end=now_ms()+ms;const char *stage="bootstrap_port";
    if(!ms || ms>2000 || !daemon){errno=EINVAL;return -1;}
    memset(&req,0,sizeof(req));memset(&b,0,sizeof(b));
    kr=task_get_bootstrap_port(mach_task_self(),&bp);if(kr!=KERN_SUCCESS)goto fail;
    stage="bootstrap_lookup";kr=bootstrap_look_up(bp,(char *)service,&server);if(kr!=KERN_SUCCESS)goto fail;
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
