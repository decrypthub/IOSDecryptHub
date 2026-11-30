#import <Foundation/Foundation.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>
static void IDHSessionConfigureSocket(int fd) {
    int yes=1; setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof(yes));
    struct timeval timeout={2,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
}
#import "../daemon/idh_http_listener.inc.m"
static unsigned passed,failed;
static void check(BOOL value,const char *name){printf("%s %s\n",value?"PASS":"FAIL",name);fflush(stdout);if(value)passed++;else failed++;}
static int connectTo(const char *host,uint16_t port){int fd=socket(AF_INET,SOCK_STREAM,0);IDHSessionConfigureSocket(fd);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)};inet_pton(AF_INET,host,&a.sin_addr);if(connect(fd,(void*)&a,sizeof(a))){close(fd);return -1;}return fd;}
static BOOL echo(int fd){char b=0;return fd>=0&&send(fd,"X",1,0)==1&&recv(fd,&b,1,0)==1&&b=='X';}
static int freePort(void){int fd=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_ANY)};if(bind(fd,(void*)&a,sizeof(a)))return -1;socklen_t size=sizeof(a);getsockname(fd,(void*)&a,&size);int port=ntohs(a.sin_port);close(fd);return port;}
static unsigned fdCount(void){unsigned count=0;for(int i=0;i<1024;i++)if(fcntl(i,F_GETFD)!=-1)count++;return count;}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=2||!strcmp(argv[1],"127.0.0.1"))return 77;
 void(^handler)(int)=^(int fd){char b;while(recv(fd,&b,1,0)==1)if(send(fd,&b,1,0)!=1)break;};
 int port=freePort();if(port<0)return 2;
 IDHHTTPListener *listener=[[IDHHTTPListener alloc]initWithPort:port handler:handler];
 NSDictionary *r=[listener setRemote:NO];check([r[@"ok"]boolValue]&&![r[@"remoteListen"]boolValue],"default_loopback_only");
 int denied=connectTo(argv[1],port);check(denied<0,"off_denies_new_LAN_connections");if(denied>=0)close(denied);
 int local=connectTo("127.0.0.1",port);check(echo(local),"loopback_available_while_LAN_off");
 r=[listener setRemote:YES];check([r[@"ok"]boolValue]&&[r[@"remoteListen"]boolValue],"on_binds_without_pairing_or_restart");
 int remote=connectTo(argv[1],port);check(echo(remote),"LAN_client_accepted");
 check(echo(local),"existing_loopback_survives_on");
 r=[listener setRemote:NO];check([r[@"ok"]boolValue]&&![r[@"remoteListen"]boolValue],"off_rebinds_without_restart");
 char b;check(remote>=0&&recv(remote,&b,1,0)==0,"off_disconnects_existing_LAN_client");if(remote>=0)close(remote);
 check(echo(local),"existing_loopback_survives_off");
 if(local>=0)close(local);usleep(100000);unsigned before=fdCount();BOOL cycles=YES;
 for(int i=0;i<30;i++){
  r=[listener setRemote:YES];int fd=connectTo(argv[1],port);BOOL e=echo(fd);
  r=[listener setRemote:NO];BOOL end=fd>=0&&recv(fd,&b,1,0)==0;
  if(fd>=0)close(fd);if(!e||!end||![r[@"ok"]boolValue])cycles=NO;
 }
 usleep(200000);check(cycles,"30_toggle_cycles_close_remote_connections");
 check(fdCount()<=before+1,"no_descriptor_growth_after_cycles");
 // Occupied port: failed ON is explicit, process stays alive, retry never silently opens LAN.
 int busyPort=freePort(),blocker=socket(AF_INET,SOCK_STREAM,0);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(busyPort),.sin_addr.s_addr=htonl(INADDR_ANY)};
 if(bind(blocker,(void*)&a,sizeof(a))||listen(blocker,1))return 3;
 IDHHTTPListener *busy=[[IDHHTTPListener alloc]initWithPort:busyPort handler:handler];
 r=[busy setRemote:YES];check(![r[@"ok"]boolValue]&&[r[@"error"]isEqual:@"port_busy"]&&![r[@"remoteListen"]boolValue],"busy_port_reports_failure_no_false_ON");
 close(blocker);r=[busy retry];check([r[@"ok"]boolValue]&&![r[@"remoteListen"]boolValue],"failed_ON_retries_loopback_only");
 denied=connectTo(argv[1],busyPort);check(denied<0,"retry_does_not_reopen_LAN");if(denied>=0)close(denied);
 printf("SUMMARY http_listener pass=%u fail=%u pid=%d\n",passed,failed,getpid());return failed?1:0;
}}
