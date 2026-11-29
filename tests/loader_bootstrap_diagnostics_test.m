// Real IPC translation unit with explicit host-only HOME/metadata/socket seams.
// No device, sandbox, peer authorization, or injection success is simulated as real.
#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import <os/log.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <assert.h>

enum { GOOD, SOCKET_FAIL, SETUP_FAIL, CONNECT_FAIL, PEER_FAIL, PEER_UID,
       WRITE_FAIL, READ_FAIL, PARSE_FAIL, READ_TIMEOUT };
static int fault,directoryError,endpointError;
static uid_t directoryUID,endpointUID;
static mode_t directoryMode,endpointMode;
static NSString *home;
static NSData *inbound;
static NSUInteger inboundOffset;
static unsigned directoryReads,endpointReads;
typedef struct {
 unsigned attempt; char endpoint[16],selection[32],stage[32];
 int selectionError,error,timeout,ok,scope;
} Record;
static Record records[13];
static _Atomic unsigned recordCount;
static pthread_mutex_t recordLock=PTHREAD_MUTEX_INITIALIZER;
static __attribute__((unused)) void testLog(const char *format,pid_t pid,unsigned attempt,const char *endpoint,
                    const char *selection,int selectionError,const char *stage,
                    int error,int timeout,int ok,int scope) {
 assert(strstr(format,"loader_bootstrap") && pid==getpid() && attempt>=1 && attempt<=13);
 pthread_mutex_lock(&recordLock);
 Record *r=&records[attempt-1];r->attempt=attempt;
 strlcpy(r->endpoint,endpoint,sizeof(r->endpoint));strlcpy(r->selection,selection,sizeof(r->selection));
 strlcpy(r->stage,stage,sizeof(r->stage));
 r->selectionError=selectionError;r->error=error;r->timeout=timeout;r->ok=ok;r->scope=scope;
 atomic_fetch_add(&recordCount,1);
 pthread_mutex_unlock(&recordLock);
}
static NSString *testHome(void) { return home; }
static int testLstat(const char *path,struct stat *info) {
 BOOL directory=[@(path) hasSuffix:@"/.idh3"],endpoint=[@(path) hasSuffix:@"/.idh3/s"];
 assert(directory||endpoint);
 if(directory)directoryReads++;else endpointReads++;
 int failure=directory?directoryError:endpointError;
 if(failure){errno=failure;return -1;}
 memset(info,0,sizeof(*info));info->st_uid=directory?directoryUID:endpointUID;
 info->st_mode=directory?directoryMode:endpointMode;return 0;
}
static int testSocket(int domain,int type,int protocol) {
 assert(domain==AF_UNIX && type==SOCK_STREAM && protocol==0);
 if(fault==SOCKET_FAIL){errno=EMFILE;return -1;}return 42;
}
static int testSetsockopt(int fd,int level,int name,const void *value,socklen_t length) {
 (void)level;(void)name;(void)value;(void)length;assert(fd==42);return 0;
}
static int testFcntl(int fd,int command,...) {
 assert(fd==42);(void)command;if(fault==SETUP_FAIL){errno=EBADF;return -1;}return 0;
}
static int testConnect(int fd,const struct sockaddr *address,socklen_t length) {
 assert(fd==42 && address->sa_family==AF_UNIX && length==sizeof(struct sockaddr_un));
 if(fault==CONNECT_FAIL){errno=EPERM;return -1;}return 0;
}
static int testPeer(int fd,uid_t *uid,gid_t *gid) {
 assert(fd==42);if(fault==PEER_FAIL){errno=ENOTCONN;return -1;}
 *uid=fault==PEER_UID?501:0;*gid=0;return 0;
}
static int testPoll(struct pollfd *items,nfds_t count,int timeout) {
 assert(count==1 && items[0].fd==42 && timeout>0);
 if(fault==READ_TIMEOUT && items[0].events==POLLIN)return 0;
 items[0].revents=items[0].events;return 1;
}
static ssize_t testSend(int fd,const void *bytes,size_t length,int flags) {
 assert(fd==42 && bytes && flags==MSG_DONTWAIT);
 if(fault==WRITE_FAIL){errno=EIO;return -1;}return (ssize_t)length;
}
static ssize_t testRecv(int fd,void *bytes,size_t length,int flags) {
 assert(fd==42 && flags==MSG_DONTWAIT);
 if(fault==READ_FAIL){errno=ECONNRESET;return -1;}
 NSUInteger available=inbound.length-inboundOffset,size=MIN(available,length);
 if(size)memcpy(bytes,(const char *)inbound.bytes+inboundOffset,size);
 inboundOffset+=size;return (ssize_t)size;
}
static int testClose(int fd) { assert(fd==42);return 0; }
#undef os_log_with_type
#define os_log_with_type(log,type,format,...) testLog(format,__VA_ARGS__)
#define NSHomeDirectory testHome
#define lstat testLstat
#define socket testSocket
#define setsockopt testSetsockopt
#define fcntl testFcntl
#define connect testConnect
#define getpeereid testPeer
#define poll testPoll
#define send testSend
#define recv testRecv
#define close testClose
#ifndef IDH_DIAGNOSTIC_SOURCE
#define IDH_DIAGNOSTIC_SOURCE "../src/session/idh_session_ipc.m"
#endif
#include IDH_DIAGNOSTIC_SOURCE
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
#undef NSHomeDirectory
#undef os_log_with_type
static void reset(void) {
 fault=GOOD;directoryError=endpointError=0;directoryUID=endpointUID=0;
 directoryMode=S_IFDIR|0755;endpointMode=S_IFSOCK|0666;
 home=@"/var/mobile/Containers/Data/Application/00000000-1111-2222-3333-444444444444";
 inboundOffset=0;directoryReads=endpointReads=0;
}
static void reply(NSDictionary *value,BOOL corrupt) {
 NSData *json=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
 uint32_t header[3]={htonl(corrupt?0:IDH_SESSION_FRAME_MAGIC),htonl(IDH_SESSION_FRAME_CONTROL),htonl((uint32_t)json.length)};
 NSMutableData *data=[NSMutableData dataWithBytes:header length:sizeof(header)];[data appendData:json];inbound=data;
}
static unsigned failures;
static void check(BOOL success,const char *label) {
 printf("%s %s\n",success?"PASS":"FAIL",label);if(!success)failures++;
}
static void drain(unsigned expected) {
 NSTimeInterval end=NSProcessInfo.processInfo.systemUptime+2;
 while(atomic_load(&recordCount)<expected && NSProcessInfo.processInfo.systemUptime<end)usleep(1000);
 check(atomic_load(&recordCount)==expected,"bounded_async_record_count");
}
static void selectionScenario(void) {
 const char *reasons[]={"directory_lstat","directory_lstat","directory_type","directory_uid","directory_mode",
 "endpoint_lstat","endpoint_type","endpoint_uid","valid","valid","home_not_container","home_not_container"};
 const int errors[]={ENOENT,EPERM,0,0,0,ENOENT,0,0,0,0,0,0};
 for(unsigned i=0;i<12;i++) {
  reset();fault=CONNECT_FAIL;
  switch(i){case 0:directoryError=ENOENT;break;case 1:directoryError=EPERM;break;
   case 2:directoryMode=S_IFLNK|0755;break;case 3:directoryUID=501;break;case 4:directoryMode=S_IFDIR|0777;break;
   case 5:endpointError=ENOENT;break;case 6:endpointMode=S_IFLNK|0777;break;case 7:endpointUID=501;break;
   case 9:home=[@"/private" stringByAppendingString:home];break;case 10:home=@"/var/mobile";break;
   case 11:home=@"/var/mobile/Containers/Data/Application/not-a-uuid";break;default:break;}
  NSDictionary *value=IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},20);
  check(!value && [IDHSessionRequestFailureInfo()[@"errno"] intValue]==EPERM,"unchanged_connect_rejection");
  check(directoryReads==(i<10?1U:0U) && endpointReads==((i>=5 && i<10)?1U:0U),"unchanged_lstat_short_circuit_count");
 }
 drain(12);
 for(unsigned i=0;i<12;i++) {
  Record r=records[i];BOOL container=i==8||i==9;
  check(r.attempt==i+1 && !strcmp(r.selection,reasons[i]) && r.selectionError==errors[i] &&
    !strcmp(r.endpoint,container?"container":"global") && !strcmp(r.stage,"connect") && r.error==EPERM,"selector_reason_errno_endpoint_match");
 }
}
static void transportScenario(void) {
 const int faults[]={SOCKET_FAIL,SETUP_FAIL,CONNECT_FAIL,PEER_FAIL,PEER_UID,WRITE_FAIL,READ_FAIL,PARSE_FAIL,GOOD,GOOD,GOOD,READ_TIMEOUT,GOOD};
 const char *stages[]={"socket","socket_setup","connect","peer","peer","write","read","parse","reply","reply","reply","read","budget"};
 const int errors[]={EMFILE,EBADF,EPERM,ENOTCONN,EACCES,EIO,ECONNRESET,EPROTO,0,0,0,ETIMEDOUT,EINVAL};
 for(unsigned i=0;i<13;i++) {
  reset();fault=faults[i];reply(i==9?@{@"ok":@NO,@"scopeEnabled":@YES}:i==10?@{@"ok":NSNull.null,@"scopeEnabled":@"not-a-boolean"}:@{@"ok":@YES,@"scopeEnabled":@NO},fault==PARSE_FAIL);
  NSDictionary *value=IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},i==12?0:20);
  int error=[IDHSessionRequestFailureInfo()[@"errno"] intValue];
  printf("OUTCOME transport case=%u response=%d errno=%d\n",i+1,value!=nil,error);
  check((value!=nil)==(i>=8 && i<=10) && error==errors[i],"unchanged_transport_or_root_reply");
 }
 reset();reply(@{@"ok":@YES,@"scopeEnabled":@YES},NO);
 check(IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},20)!=nil,"record_cap_does_not_stop_request");
 drain(13);
 for(unsigned i=0;i<13;i++) {
  Record r=records[i];check(!strcmp(r.stage,stages[i]) && r.error==errors[i] && r.timeout==(i==11),"terminal_stage_errno_timeout_match");
  if(i<8 || i>10)check(r.ok==-1 && r.scope==-1,"no_reply_is_unknown_not_false_success");
 }
 check(records[8].ok==1 && records[8].scope==0 && records[9].ok==0 && records[9].scope==1 && records[10].ok==-1 && records[10].scope==-1,"typed_policy_reply_and_malformed_fields");
}
static void silenceScenario(void) {
 reset();
 for(unsigned i=0;i<500;i++)(void)IDHSessionRequestWithTimeout(@{@"action":@"agent_sync"},0);
 check(atomic_load(&recordCount)==0,"agent_high_frequency_requests_emit_no_diagnostics");
 for(unsigned i=0;i<25;i++) {
  errno=E2BIG;(void)IDHSessionRequestWithTimeout(@{@"action":@"loader_bootstrap"},0);
  check(errno==E2BIG,"diagnostics_preserve_original_errno");
 }
 drain(13);
 for(unsigned i=0;i<13;i++)check(records[i].attempt==i+1 && !strcmp(records[i].stage,"budget") && !strcmp(records[i].endpoint,"unselected"),"maximum_13_budget_records_no_path_payload");
}
int main(int argc,const char **argv) { @autoreleasepool {
 if(argc!=2)return 64;
 puts("HOST_ONLY declared metadata/socket/log seams; not sandbox or real peer proof");
 if(!strcmp(argv[1],"selection"))selectionScenario();
 else if(!strcmp(argv[1],"transport"))transportScenario();
 else if(!strcmp(argv[1],"silence"))silenceScenario();else return 64;
 printf("SUMMARY %s failures=%u records=%u\n",argv[1],failures,atomic_load(&recordCount));
 return failures?1:0;
} }
