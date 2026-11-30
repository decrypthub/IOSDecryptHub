#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import "../src/session/idh_session_ipc.m"
#include <assert.h>
int main(void) {@autoreleasepool {
 int fds[2];assert(socketpair(AF_UNIX,SOCK_STREAM,0,fds)==0);IDHSessionConfigureSocket(fds[0]);IDHSessionConfigureSocket(fds[1]);
 NSTimeInterval start=NSProcessInfo.processInfo.systemUptime;requestDeadline=start+0.020;assert(IDHSessionReadFrame(fds[1])==nil);NSTimeInterval elapsed=NSProcessInfo.processInfo.systemUptime-start;requestDeadline=0;assert(elapsed>=0.010 && elapsed<0.150);close(fds[0]);close(fds[1]);
 assert(socketpair(AF_UNIX,SOCK_STREAM,0,fds)==0);IDHSessionConfigureSocket(fds[0]);IDHSessionConfigureSocket(fds[1]);int writer=fds[0];dispatch_semaphore_t done=dispatch_semaphore_create(0);
 dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{uint8_t byte=0x49;for(int i=0;i<20;i++){(void)send(writer,&byte,1,0);usleep(5000);}dispatch_semaphore_signal(done);});
 start=NSProcessInfo.processInfo.systemUptime;requestDeadline=start+0.020;assert(IDHSessionReadFrame(fds[1])==nil);NSTimeInterval fragmented=NSProcessInfo.processInfo.systemUptime-start;requestDeadline=0;assert(fragmented>=0.010 && fragmented<0.150);dispatch_semaphore_wait(done,DISPATCH_TIME_FOREVER);close(fds[0]);close(fds[1]);
 assert(IDHSessionRequestWithTimeout(@{},0)==nil && IDHSessionRequestWithTimeout(@{},2001)==nil);
 printf("PASS transport deadline: silent %.3fms, progressing fragment %.3fms; invalid budgets rejected, no old frame fallback\n",elapsed*1000,fragmented*1000);
 }return 0;}
