/* Exact production Mach TU; declared host Mach/fileport/UID/path/clock seams.
 * Tests parser/auth/nonce/server structure/resource lifetimes, NOT kernel policy. */
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../src/session/idh_mach_transport.h"
enum {GOOD,BAD_SIZE,BAD_ID,BAD_COMPLEX,BAD_COUNT,BAD_TYPE,BAD_DISPOSITION,BAD_PROTOCOL,BAD_NONCE,BAD_TRAILER,SHORT_TRAILER,BAD_UID,BAD_PID,LOOKUP_FAIL,ALLOC_FAIL,SEND_FAIL,RECV_FAIL,DEADLINE,FD_FAIL,SERVER_UID,PATH_FAIL,PAIR_FAIL,WRAP_FAIL};
static int fault,serverMode;static unsigned receives,sends,madeFD,pairs,wrapped,destroyed,deallocated,closed;
static uint64_t clockMS=1000,requestNonce[2];static unsigned passed,failed;
static kern_return_t hostBootstrap(task_t,mach_port_t*);
static kern_return_t hostLookup(mach_port_t,const char*,mach_port_t*);
static kern_return_t hostCheckin(mach_port_t,const char*,mach_port_t*);
static kern_return_t hostAllocate(ipc_space_t,mach_port_right_t,mach_port_name_t*);
static kern_return_t hostDeallocate(ipc_space_t,mach_port_name_t);
static kern_return_t hostRefs(ipc_space_t,mach_port_name_t,mach_port_right_t,mach_port_delta_t);
static mach_msg_return_t hostMessage(mach_msg_header_t*,mach_msg_option_t,mach_msg_size_t,mach_msg_size_t,mach_port_name_t,mach_msg_timeout_t,mach_port_name_t);
static void hostDestroy(mach_msg_header_t*);
int hostMakeFD(mach_port_t);int hostMakePort(int,mach_port_t*);
static int hostPair(int,int,int,int[2]);static int hostSet(int,int,int,const void*,socklen_t);
static int hostFcntl(int,int,...);static int hostClose(int);static int hostClock(clockid_t,struct timespec*);static uid_t hostUID(void);static void *hostSymbol(void*,const char*);
#undef mach_task_self
#define mach_task_self() ((mach_port_t)1)
#undef task_get_bootstrap_port
#define task_get_bootstrap_port hostBootstrap
#define bootstrap_look_up hostLookup
#define bootstrap_check_in hostCheckin
#define mach_port_allocate hostAllocate
#define mach_port_deallocate hostDeallocate
#define mach_port_mod_refs hostRefs
#define mach_msg hostMessage
#define mach_msg_destroy hostDestroy
#define fileport_makefd hostMakeFD
#define fileport_makeport hostMakePort
#define socketpair hostPair
#define setsockopt hostSet
#define fcntl hostFcntl
#define close hostClose
#define clock_gettime hostClock
#define geteuid hostUID
#define dlsym hostSymbol
#ifndef IDH_MACH_SOURCE
#define IDH_MACH_SOURCE "../src/session/idh_mach_transport.c"
#endif
#include IDH_MACH_SOURCE
#undef dlsym
#undef geteuid
#undef clock_gettime
#undef close
#undef fcntl
#undef setsockopt
#undef socketpair
#undef fileport_makeport
#undef fileport_makefd
#undef mach_msg_destroy
#undef mach_msg
#undef mach_port_mod_refs
#undef mach_port_deallocate
#undef mach_port_allocate
#undef bootstrap_check_in
#undef bootstrap_look_up
#undef task_get_bootstrap_port
static kern_return_t hostBootstrap(task_t a,mach_port_t *p){(void)a;*p=10;return KERN_SUCCESS;}
static kern_return_t hostLookup(mach_port_t a,const char *s,mach_port_t *p){(void)a;if(strcmp(s,IDH_MACH_SERVICE))abort();if(fault==LOOKUP_FAIL)return BOOTSTRAP_UNKNOWN_SERVICE;*p=20;return KERN_SUCCESS;}
static kern_return_t hostCheckin(mach_port_t a,const char *s,mach_port_t *p){return hostLookup(a,s,p);}
static kern_return_t hostAllocate(ipc_space_t a,mach_port_right_t r,mach_port_name_t *p){(void)a;(void)r;if(fault==ALLOC_FAIL)return KERN_RESOURCE_SHORTAGE;*p=30;return KERN_SUCCESS;}
static kern_return_t hostDeallocate(ipc_space_t a,mach_port_name_t p){(void)a;(void)p;deallocated++;return KERN_SUCCESS;}
static kern_return_t hostRefs(ipc_space_t a,mach_port_name_t p,mach_port_right_t r,mach_port_delta_t d){(void)a;(void)p;(void)r;(void)d;return KERN_SUCCESS;}
static void hostDestroy(mach_msg_header_t *h){(void)h;destroyed++;}
static void trailer(Receive *b,unsigned uid,unsigned pid){mach_msg_header_t *h=(void*)b;size_t n=(h->msgh_size+3u)&~(size_t)3u;mach_msg_audit_trailer_t *t=(void*)(b->bytes+n);memset(t,0,sizeof(*t));t->msgh_trailer_type=fault==BAD_TRAILER?99:MACH_MSG_TRAILER_FORMAT_0;t->msgh_trailer_size=fault==SHORT_TRAILER?0:sizeof(*t);t->msgh_audit.val[1]=uid;t->msgh_audit.val[5]=pid;t->msgh_audit.val[7]=77;}
static mach_msg_return_t hostMessage(mach_msg_header_t *h,mach_msg_option_t o,mach_msg_size_t snd,mach_msg_size_t rcv,mach_port_name_t name,mach_msg_timeout_t ms,mach_port_name_t notify){
 (void)rcv;(void)name;(void)ms;(void)notify;
 if(o&MACH_SEND_MSG){sends++;if(fault==SEND_FAIL)return MACH_SEND_TIMED_OUT;
  if(!serverMode){if(snd!=sizeof(Hello))abort();Hello *q=(void*)h;memcpy(requestNonce,q->nonce,sizeof(requestNonce));if(fault==DEADLINE)clockMS+=3000;}
  else {Offer *q=(void*)h;if(snd!=sizeof(Offer)||q->body.msgh_descriptor_count!=1||q->endpoint.disposition!=MACH_MSG_TYPE_COPY_SEND||memcmp(q->nonce,requestNonce,sizeof(requestNonce)))abort();}
  return KERN_SUCCESS;
 }
 receives++;if(fault==RECV_FAIL)return MACH_RCV_TIMED_OUT;if(!(o&MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT)))abort();
 Receive *b=(void*)h;memset(b,0,sizeof(*b));
 if(serverMode){Hello *q=&b->hello.m;q->h.msgh_size=sizeof(*q);q->h.msgh_id=IDH_MACH_MSG;q->h.msgh_remote_port=31;q->h.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND_ONCE,0);q->protocol=IDH_MACH_PROTOCOL;requestNonce[0]=12;requestNonce[1]=34;memcpy(q->nonce,requestNonce,sizeof(requestNonce));
  if(fault==BAD_SIZE)q->h.msgh_size-=4;if(fault==BAD_ID)q->h.msgh_id++;if(fault==BAD_COMPLEX)q->h.msgh_bits|=MACH_MSGH_BITS_COMPLEX;if(fault==BAD_DISPOSITION)q->h.msgh_bits=MACH_MSGH_BITS(MACH_MSG_TYPE_PORT_SEND,0);if(fault==BAD_PROTOCOL)q->protocol++;
  trailer(b,fault==BAD_UID?0:501,fault==BAD_PID?1:222);
 } else {Offer *q=&b->offer.m;q->h.msgh_size=sizeof(*q);q->h.msgh_id=IDH_MACH_MSG+1;q->h.msgh_bits=MACH_MSGH_BITS_COMPLEX;q->body.msgh_descriptor_count=1;q->endpoint.name=60;q->endpoint.type=MACH_MSG_PORT_DESCRIPTOR;q->endpoint.disposition=MACH_MSG_TYPE_PORT_SEND;q->protocol=IDH_MACH_PROTOCOL;memcpy(q->nonce,requestNonce,sizeof(requestNonce));
  if(fault==BAD_SIZE)q->h.msgh_size-=4;if(fault==BAD_ID)q->h.msgh_id++;if(fault==BAD_COMPLEX)q->h.msgh_bits=0;if(fault==BAD_COUNT)q->body.msgh_descriptor_count=0;if(fault==BAD_TYPE)q->endpoint.type=MACH_MSG_OOL_DESCRIPTOR;if(fault==BAD_DISPOSITION)q->endpoint.disposition=MACH_MSG_TYPE_PORT_SEND_ONCE;if(fault==BAD_PROTOCOL)q->protocol++;if(fault==BAD_NONCE)q->nonce[1]^=1;
  trailer(b,fault==BAD_UID?501:0,fault==BAD_PID?1:333);
 }
 return KERN_SUCCESS;
}
int hostMakeFD(mach_port_t p){(void)p;madeFD++;if(fault==FD_FAIL){errno=EPERM;return -1;}return 42;}
int hostMakePort(int fd,mach_port_t *p){(void)fd;wrapped++;if(fault==WRAP_FAIL){errno=EIO;return -1;}*p=60;return 0;}
static int hostPair(int a,int b,int c,int p[2]){(void)a;(void)b;(void)c;pairs++;if(fault==PAIR_FAIL){errno=EMFILE;return -1;}p[0]=40;p[1]=41;return 0;}
static int hostSet(int a,int b,int c,const void *d,socklen_t e){(void)a;(void)b;(void)c;(void)d;(void)e;return 0;}
static int hostFcntl(int a,int b,...){(void)a;(void)b;return 0;}
static int hostClose(int fd){(void)fd;closed++;return 0;}
static int hostClock(clockid_t c,struct timespec *t){(void)c;t->tv_sec=clockMS/1000;t->tv_nsec=(clockMS%1000)*1000000;return 0;}
static uid_t hostUID(void){return fault==SERVER_UID?501:0;}
static int hostPath(int pid,void *buf,uint32_t n){if(pid!=222)abort();if(fault==PATH_FAIL)return 0;strlcpy(buf,"/owned/fixture",n);return 15;}
static void *hostSymbol(void *h,const char *name){(void)h;if(strcmp(name,"proc_pidpath"))abort();return (void*)hostPath;}
static void reset(int mode,int f){serverMode=mode;fault=f;receives=sends=madeFD=pairs=wrapped=destroyed=deallocated=closed=0;clockMS=1000;}
static void check(int good,const char *name){printf("%s %s\n",good?"PASS":"FAIL",name);if(good)passed++;else failed++;}
int main(void){IDHMachPeer peer;
 puts("HOST_ONLY exact production Mach TU; synthetic API results/audit trailers; not kernel authorization proof");
 reset(0,GOOD);check(IDHMachClientOpen(IDH_MACH_SERVICE,20,&peer)==42&&peer.euid==0&&peer.pid==333&&peer.pidversion==77&&madeFD==1&&destroyed==1,"client_accepts_kernel_root_and_nonce_then_imports_one_fileport");
 int cf[]={BAD_SIZE,BAD_ID,BAD_COMPLEX,BAD_COUNT,BAD_TYPE,BAD_DISPOSITION,BAD_PROTOCOL,BAD_NONCE,BAD_TRAILER,SHORT_TRAILER,BAD_UID,BAD_PID};
 for(unsigned i=0;i<sizeof(cf)/sizeof(cf[0]);i++){reset(0,cf[i]);int fd=IDHMachClientOpen(IDH_MACH_SERVICE,20,&peer);char label[80];snprintf(label,sizeof(label),"client_reject_case_%d_before_fileport_makefd",cf[i]);check(fd<0&&!madeFD&&destroyed==1,label);}
 for(unsigned f=LOOKUP_FAIL;f<=DEADLINE;f++){reset(0,(int)f);check(IDHMachClientOpen(IDH_MACH_SERVICE,20,&peer)<0&&!madeFD,"client_Mach_failure_or_deadline_no_endpoint_import");if(f==DEADLINE)check(!receives&&errno==ETIMEDOUT,"single_end_to_end_deadline_not_reset_after_send");}
 reset(0,GOOD);check(IDHMachClientOpen(IDH_MACH_SERVICE,0,&peer)<0&&!receives&&!sends,"zero_timeout_rejected_before_Mach");check(IDHMachClientOpen(IDH_MACH_SERVICE,2001,&peer)<0&&!receives&&!sends,"over2s_open_rejected_before_Mach");
 reset(0,FD_FAIL);check(IDHMachClientOpen(IDH_MACH_SERVICE,20,&peer)<0&&madeFD==1&&destroyed==1,"fileport_import_failure_destroys_received_right");
 reset(1,GOOD);check(IDHMachServerAccept(20,1000,&peer)==40&&peer.euid==501&&peer.pid==222&&peer.pidversion==77&&!strcmp(peer.executable,"/owned/fixture")&&pairs==1&&wrapped==1&&closed==1,"server_uses_kernel_UID_PID_pidversion_path_not_socketpair_creator");
 int sf[]={BAD_SIZE,BAD_ID,BAD_COMPLEX,BAD_DISPOSITION,BAD_PROTOCOL,BAD_TRAILER,SHORT_TRAILER,BAD_UID,BAD_PID,SERVER_UID,PATH_FAIL};
 for(unsigned i=0;i<sizeof(sf)/sizeof(sf[0]);i++){reset(1,sf[i]);int fd=IDHMachServerAccept(20,1000,&peer);char label[80];snprintf(label,sizeof(label),"server_reject_case_%d_before_socketpair",sf[i]);check(fd<0&&!pairs&&!wrapped,label);}
 reset(1,WRAP_FAIL);check(IDHMachServerAccept(20,1000,&peer)<0&&closed==2,"server_wrap_failure_closes_both_socket_ends");
 reset(1,SEND_FAIL);check(IDHMachServerAccept(20,1000,&peer)<0&&closed==2&&deallocated>=1,"server_send_failure_releases_wrapper_and_both_ends");
 printf("SUMMARY mach_transport pass=%u fail=%u\n",passed,failed);return failed?1:0;
}
