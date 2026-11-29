// HOST SEAMS: bundle identity, Mach-open boundary, Unix syscalls, log sink.
// Includes exact production client TU. Not a Mach kernel/sandbox/device proof.
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <os/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <assert.h>
#include "../src/session/idh_mach_transport.h"
enum { GOOD,MACH_FAIL,SOCKET_FAIL,SETUP_FAIL,CONNECT_FAIL,PEER_FAIL,PEER_UID,WRITE_FAIL,READ_FAIL,PARSE_FAIL,READ_TIMEOUT };
static int fault;static NSString *bundleID;
static unsigned machCalls,unixCalls,metadataCalls,peerCalls,connectCalls;
static unsigned machBudget;static NSData *inbound;static NSUInteger inboundOffset;
typedef struct {unsigned attempt;char endpoint[16],selection[32],stage[32];int error,timeout,ok,scope;} Record;
static Record records[13];static _Atomic unsigned recordCount;
static pthread_mutex_t logLock=PTHREAD_MUTEX_INITIALIZER;
@interface HostBundle:NSObject
+ (instancetype)mainBundle; - (NSString *)bundleIdentifier;
@end
@implementation HostBundle
+ (instancetype)mainBundle{return [self new];}
- (NSString *)bundleIdentifier{return bundleID;}
@end
static void hostLog(const char *format,pid_t pid,unsigned attempt,const char *endpoint,const char *selection,int selectionError,const char *stage,int error,int timeout,int ok,int scope) {
 assert(strstr(format,"loader_bootstrap")&&pid==getpid()&&attempt>=1&&attempt<=13);(void)selectionError;
 pthread_mutex_lock(&logLock);Record *r=&records[attempt-1];r->attempt=attempt;
 strlcpy(r->endpoint,endpoint,sizeof(r->endpoint));strlcpy(r->selection,selection,sizeof(r->selection));strlcpy(r->stage,stage,sizeof(r->stage));r->error=error;r->timeout=timeout;r->ok=ok;r->scope=scope;
 atomic_fetch_add(&recordCount,1);pthread_mutex_unlock(&logLock);
}
static int hostMachOpen(const char *service,unsigned ms,IDHMachPeer *peer) {
 assert(!strcmp(service,IDH_MACH_SERVICE)&&ms>0&&ms<=2000);machCalls++;machBudget=ms;
 if(fault==MACH_FAIL){errno=EPERM;return -1;}memset(peer,0,sizeof(*peer));peer->euid=0;peer->pid=123;peer->pidversion=7;return 42;
}
static int hostLstat(const char *path,struct stat *st){(void)path;(void)st;metadataCalls++;errno=EPERM;return -1;}
static int hostSocket(int family,int type,int protocol){assert(family==AF_UNIX&&type==SOCK_STREAM&&!protocol);unixCalls++;if(fault==SOCKET_FAIL){errno=EMFILE;return -1;}return 42;}
static int hostSet(int fd,int level,int option,const void *value,socklen_t size){assert(fd==42);(void)level;(void)option;(void)value;(void)size;return 0;}
static int hostFcntl(int fd,int cmd,...){assert(fd==42);(void)cmd;if(fault==SETUP_FAIL){errno=EBADF;return -1;}return 0;}
static int hostConnect(int fd,const struct sockaddr *a,socklen_t n){assert(fd==42&&a->sa_family==AF_UNIX&&n==sizeof(struct sockaddr_un));connectCalls++;if(fault==CONNECT_FAIL){errno=EPERM;return -1;}return 0;}
static int hostPeer(int fd,uid_t *uid,gid_t *gid){assert(fd==42);peerCalls++;if(fault==PEER_FAIL){errno=ENOTCONN;return -1;}*uid=fault==PEER_UID?501:0;*gid=0;return 0;}
static int hostPoll(struct pollfd *a,nfds_t n,int timeout){assert(n==1&&a[0].fd==42&&timeout>0);if(fault==READ_TIMEOUT&&a[0].events==POLLIN){usleep(1000);return 0;}a[0].revents=a[0].events;return 1;}
static ssize_t hostSend(int fd,const void *b,size_t n,int flags){assert(fd==42&&b&&flags==MSG_DONTWAIT);if(fault==WRITE_FAIL){errno=EIO;return -1;}return (ssize_t)n;}
static ssize_t hostRecv(int fd,void *b,size_t n,int flags){assert(fd==42&&flags==MSG_DONTWAIT);if(fault==READ_FAIL){errno=ECONNRESET;return -1;}NSUInteger take=MIN(n,inbound.length-inboundOffset);if(take)memcpy(b,(const char *)inbound.bytes+inboundOffset,take);inboundOffset+=take;return (ssize_t)take;}
static int hostClose(int fd){assert(fd==42);return 0;}
#undef os_log_with_type
#define os_log_with_type(log,type,format,...) hostLog(format,__VA_ARGS__)
#define NSBundle HostBundle
#define IDHMachClientOpen hostMachOpen
#define lstat hostLstat
#define socket hostSocket
#define setsockopt hostSet
#define fcntl hostFcntl
#define connect hostConnect
#define getpeereid hostPeer
#define poll hostPoll
#define send hostSend
#define recv hostRecv
#define close hostClose
#ifndef IDH_CLIENT_SOURCE
#define IDH_CLIENT_SOURCE "../src/session/idh_session_ipc.m"
#endif
#include IDH_CLIENT_SOURCE
#undef close
#undef recv
#undef send
#undef poll
#undef getpeereid
#undef connect
#undef fcntl
#undef setsockopt
#undef socket
#undef lstat
#undef IDHMachClientOpen
#undef NSBundle
#undef os_log_with_type
static unsigned failures,passed;
static void check(BOOL good,const char *name){printf("%s %s\n",good?"PASS":"FAIL",name);if(good)passed++;else failures++;}
static void reset(void){fault=GOOD;bundleID=@"org.decrypthub.owned.host";machCalls=unixCalls=metadataCalls=peerCalls=connectCalls=machBudget=0;inboundOffset=0;}
static void reply(NSDictionary *value,BOOL corrupt){NSData *json=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];uint32_t h[3]={htonl(corrupt?0:IDH_SESSION_FRAME_MAGIC),htonl(IDH_SESSION_FRAME_CONTROL),htonl((uint32_t)json.length)};NSMutableData *data=[NSMutableData dataWithBytes:h length:sizeof(h)];[data appendData:json];inbound=data;}
static __attribute__((unused)) void drain(unsigned expected){NSTimeInterval end=NSProcessInfo.processInfo.systemUptime+2;while(atomic_load(&recordCount)<expected&&NSProcessInfo.processInfo.systemUptime<end)usleep(1000);check(atomic_load(&recordCount)==expected,"bounded_async_log_count");}
