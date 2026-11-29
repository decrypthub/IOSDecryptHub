// macOS integration seam: real Mach messages/fileports/socketpairs; only service
// discovery name and euid roles are mapped. Kernel PID/pidversion remain genuine.
// This runs an unprivileged host fixture, NOT iOS root/sandbox authorization.
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "ROOT/src/session/idh_mach_transport.h"
static _Atomic bool hostMachStopped;
static mach_port_t hostMachReceive=MACH_PORT_NULL;
static uid_t hostDaemonUID(void){return 0;}
static kern_return_t hostServiceLookup(mach_port_t bp,const char *name,mach_port_t *port){
 assert(!strcmp(name,IDH_MACH_SERVICE));const char *owned=getenv("IDH_HOST_MACH_SERVICE");
 if(!owned||atomic_load(&hostMachStopped))return BOOTSTRAP_UNKNOWN_SERVICE;
 return bootstrap_look_up(bp,(char *)owned,port);
}
static mach_msg_return_t hostRoleMessage(mach_msg_header_t *h,mach_msg_option_t o,mach_msg_size_t snd,mach_msg_size_t rcv,mach_port_name_t name,mach_msg_timeout_t timeout,mach_port_name_t notify){
 mach_msg_return_t kr=mach_msg(h,o,snd,rcv,name,timeout,notify);
 if(kr==KERN_SUCCESS&&(o&MACH_RCV_MSG)){
  size_t off=(h->msgh_size+3u)&~(size_t)3u;
  mach_msg_audit_trailer_t *t=(void*)((char*)h+off);
  if(t->msgh_trailer_type==MACH_MSG_TRAILER_FORMAT_0&&t->msgh_trailer_size>=sizeof(*t)){
   // Explicit credential ROLE seam only, never fake PID or generation.
   if(h->msgh_id==IDH_MACH_MSG)t->msgh_audit.val[1]=501;
   else if(h->msgh_id==IDH_MACH_MSG+1)t->msgh_audit.val[1]=0;
  }
 }
 return kr;
}
#define geteuid hostDaemonUID
#define bootstrap_look_up hostServiceLookup
#define mach_msg hostRoleMessage
#include "ROOT/src/session/idh_mach_transport.c"
#undef mach_msg
#undef bootstrap_look_up
#undef geteuid
static void fixtureStopMach(void){atomic_store(&hostMachStopped,true);if(hostMachReceive!=MACH_PORT_NULL){mach_port_mod_refs(mach_task_self(),hostMachReceive,MACH_PORT_RIGHT_RECEIVE,-1);hostMachReceive=MACH_PORT_NULL;}}
static BOOL fixtureStartMach(IDHSessionService *service,dispatch_queue_t queue){
 char name[160];snprintf(name,sizeof(name),"org.decrypthub.host.mach.%d.%u",getpid(),arc4random());setenv("IDH_HOST_MACH_SERVICE",name,1);atomic_store(&hostMachStopped,false);
 mach_port_t bp=MACH_PORT_NULL; kern_return_t kr=task_get_bootstrap_port(mach_task_self(),&bp);
 if(kr==KERN_SUCCESS)kr=mach_port_allocate(mach_task_self(),MACH_PORT_RIGHT_RECEIVE,&hostMachReceive);
 if(kr==KERN_SUCCESS)kr=mach_port_insert_right(mach_task_self(),hostMachReceive,hostMachReceive,MACH_MSG_TYPE_MAKE_SEND);
 if(kr==KERN_SUCCESS)kr=bootstrap_register(bp,name,hostMachReceive);
 if(bp!=MACH_PORT_NULL)mach_port_deallocate(mach_task_self(),bp);
 if(kr!=KERN_SUCCESS){fprintf(stderr,"HOST_MACH_REGISTER kr=%d %s\n",kr,mach_error_string(kr));return NO;}
 serveMach(hostMachReceive,service,queue);puts("HOST_SEAM real_Mach_fileports serviceName+euidRoles_only kernelPID_preserved");return YES;
}
