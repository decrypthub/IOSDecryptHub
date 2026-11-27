#import "idh_session_ipc.h"
#if DH_DEVICE_SESSIONS
#include "../hooks/behavior/hook_network.h"
#endif
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <math.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

NSString *const IDHSessionSocketPath = @"/private/var/run/idhjd-v1.sock";
NSString *const IDHSessionStateDirectory = @"/private/var/db/idhjd-v1";
NSString *const IDHSessionModePath = @"/private/var/db/idhjd-v1/enabled";
NSString *const IDHSessionRemotePath = @"/private/var/db/idhjd-v1/listen-remote";

BOOL IDHSessionModeEnabled(void) {
    struct stat info;
    return lstat(IDHSessionModePath.fileSystemRepresentation, &info) == 0 &&
        info.st_uid == 0 && S_ISREG(info.st_mode) && !(info.st_mode & 022);
}

NSString *IDHSessionExecutablePath(pid_t pid) {
    static int (*pathForPID)(int, void *, uint32_t);
    static dispatch_once_t once;
    dispatch_once(&once, ^{ pathForPID = dlsym(RTLD_DEFAULT, "proc_pidpath"); });
    char path[4096] = {0};
    char canonical[PATH_MAX];
    if (!pathForPID || pathForPID(pid, path, sizeof(path)) <= 0 || !realpath(path, canonical)) return nil;
    return [NSString stringWithUTF8String:canonical];
}

void IDHSessionConfigureSocket(int fd) {
    int yes = 1;
    struct timeval timeout = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
}

static _Thread_local NSTimeInterval requestDeadline;
static BOOL waitReady(int fd, short events, NSTimeInterval deadline) {
    while (NSProcessInfo.processInfo.systemUptime < deadline) {
        NSTimeInterval remaining=deadline-NSProcessInfo.processInfo.systemUptime;
        if(remaining<=0)return NO;
        struct pollfd item={.fd=fd,.events=events};
        int result=poll(&item,1,(int)ceil(remaining*1000));
        if(result<0 && errno==EINTR)continue;
        return result>0 && (item.revents & (events|POLLHUP));
    } return NO;
}
static BOOL transfer(int fd, void *bytes, size_t length, BOOL sending) {
    NSTimeInterval deadline=requestDeadline>0?requestDeadline:NSProcessInfo.processInfo.systemUptime+2;
    size_t offset=0;
    while(offset<length) {
        if(!waitReady(fd,sending?POLLOUT:POLLIN,deadline))return NO;
        char *buffer=(char *)bytes+offset;
        ssize_t count=sending?send(fd,buffer,length-offset,MSG_DONTWAIT):recv(fd,buffer,length-offset,MSG_DONTWAIT);
        if(count<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(count<=0)return NO;offset+=(size_t)count;
    } return YES;
}

BOOL IDHSessionReadBytes(int fd, void *bytes, size_t length) {
    return transfer(fd, bytes, length, NO);
}

BOOL IDHSessionWriteBytes(int fd, const void *bytes, size_t length) {
    return transfer(fd, (void *)bytes, length, YES);
}

static uint32_t frameClass(NSDictionary *message) {
    return [message[@"action"] isEqual:@"agent_sync"] ? IDH_SESSION_FRAME_EVENT : IDH_SESSION_FRAME_CONTROL;
}

static uint32_t frameBudget(uint32_t kind) {
    if (kind == IDH_SESSION_FRAME_EVENT) return IDH_SESSION_MAX_EVENT_BYTES;
    if (kind == IDH_SESSION_FRAME_CONTROL) return IDH_SESSION_MAX_CONTROL_BYTES;
    return 0;
}

NSDictionary *IDHSessionReadFrame(int fd) {
    uint32_t header[3];
    if (!IDHSessionReadBytes(fd, header, sizeof(header))) return nil;
    uint32_t magic = ntohl(header[0]), kind = ntohl(header[1]), length = ntohl(header[2]);
    uint32_t budget = frameBudget(kind);
    // Validate before allocating; protocol1 and unknown classes are not accepted.
    if (magic != IDH_SESSION_FRAME_MAGIC || !budget || !length || length > budget) return nil;
    NSMutableData *json = [NSMutableData dataWithLength:length];
    if (!IDHSessionReadBytes(fd, json.mutableBytes, length)) return nil;
    id value = [NSJSONSerialization JSONObjectWithData:json options:0 error:NULL];
    if (![value isKindOfClass:NSDictionary.class] || frameClass(value) != kind) return nil;
    return value;
}

BOOL IDHSessionWriteFrame(int fd, NSDictionary *response) {
    if (![response isKindOfClass:NSDictionary.class] || ![NSJSONSerialization isValidJSONObject:response]) return NO;
    NSData *json = [NSJSONSerialization dataWithJSONObject:response options:0 error:NULL];
    uint32_t kind = frameClass(response);
    if (!json.length || json.length > frameBudget(kind)) return NO;
    uint32_t header[3] = {htonl(IDH_SESSION_FRAME_MAGIC), htonl(kind), htonl((uint32_t)json.length)};
    return IDHSessionWriteBytes(fd, header, sizeof(header)) &&
        IDHSessionWriteBytes(fd, json.bytes, json.length);
}

NSDictionary *IDHSessionRequest(NSDictionary *request) { return IDHSessionRequestWithTimeout(request,2000); }
NSDictionary *IDHSessionRequestWithTimeout(NSDictionary *request, unsigned timeoutMs) {
    if(!timeoutMs || timeoutMs>2000)return nil;
    NSTimeInterval savedDeadline=requestDeadline;
    requestDeadline=NSProcessInfo.processInfo.systemUptime+(double)timeoutMs/1000;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0){requestDeadline=savedDeadline;return nil;}
#if DH_DEVICE_SESSIONS
    dh_net_mark_internal_fd(fd);
#endif
    IDHSessionConfigureSocket(fd);
    int flags=fcntl(fd,F_GETFL,0);BOOL nonblocking=flags>=0 && fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0;
    struct sockaddr_un address={.sun_family=AF_UNIX};
    strlcpy(address.sun_path,IDHSessionSocketPath.fileSystemRepresentation,sizeof(address.sun_path));
    NSDictionary *response=nil;
    @try {
        int connected=nonblocking?connect(fd,(void *)&address,sizeof(address)):-1;
        if(connected<0 && (errno==EINPROGRESS || errno==EWOULDBLOCK) && waitReady(fd,POLLOUT,requestDeadline)) {
            int error=0;socklen_t size=sizeof(error);
            if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)==0 && error==0)connected=0;
        }
        uid_t uid;gid_t gid;
        if(connected==0 && getpeereid(fd,&uid,&gid)==0 && uid==0 && NSProcessInfo.processInfo.systemUptime<requestDeadline) {
            NSMutableDictionary *message=[request mutableCopy];message[@"protocol"]=@(IDH_SESSION_PROTOCOL);
            if(IDHSessionWriteFrame(fd,message))response=IDHSessionReadFrame(fd);
        }
    } @finally {close(fd);requestDeadline=savedDeadline;}
    return response;
}
