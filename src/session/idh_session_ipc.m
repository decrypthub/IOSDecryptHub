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
#include <stdatomic.h>
#include <string.h>
#import <os/log.h>

NSString *const IDHSessionSocketPath = @"/private/var/run/idhjd-v1.sock";
NSString *const IDHSessionStateDirectory = @"/private/var/db/idhjd-v1";
NSString *const IDHSessionModePath = @"/private/var/db/idhjd-v1/enabled";
NSString *const IDHSessionRemotePath = @"/private/var/db/idhjd-v1/listen-remote";

typedef struct { const char *selection; int error; } LoaderSelectionDiagnostic;
static _Thread_local LoaderSelectionDiagnostic loaderSelectionDiagnostic;
static void noteLoaderSelection(const char *selection,int error) {
    int savedError=errno;
    if(loaderSelectionDiagnostic.selection)
        loaderSelectionDiagnostic=(LoaderSelectionDiagnostic){selection,error};
    errno=savedError;
}

static NSString *containerSocketPath(NSString *home) {
    NSString *directory = [home stringByAppendingPathComponent:@".idh3"];
    NSString *endpoint = [directory stringByAppendingPathComponent:@"s"];
    struct stat info;
    // A container-shaped HOME does not prove that root could publish an alias.
    // Never adopt an App-owned directory/socket or follow its symlink here.
    int result=lstat(directory.fileSystemRepresentation, &info);
    if (result != 0 ||
        !S_ISDIR(info.st_mode) || info.st_uid != 0 || (info.st_mode & 0777) != 0755)
    {
        if(result!=0)noteLoaderSelection("directory_lstat",errno);
        else if(!S_ISDIR(info.st_mode))noteLoaderSelection("directory_type",0);
        else if(info.st_uid!=0)noteLoaderSelection("directory_uid",0);
        else noteLoaderSelection("directory_mode",0);
        return nil;
    }
    result=lstat(endpoint.fileSystemRepresentation, &info);
    if (result != 0 ||
        !S_ISSOCK(info.st_mode) || info.st_uid != 0)
    {
        if(result!=0)noteLoaderSelection("endpoint_lstat",errno);
        else if(!S_ISSOCK(info.st_mode))noteLoaderSelection("endpoint_type",0);
        else noteLoaderSelection("endpoint_uid",0);
        return nil;
    }
    noteLoaderSelection("valid",0);
    return endpoint;
}

NSString *IDHSessionClientSocketPath(void) {
    noteLoaderSelection("home_not_container",0);
    NSString *home = NSHomeDirectory().stringByStandardizingPath;
    NSString *parent = home.stringByDeletingLastPathComponent;
    if (([parent isEqual:@"/var/mobile/Containers/Data/Application"] ||
         [parent isEqual:@"/private/var/mobile/Containers/Data/Application"]) &&
        [[NSUUID alloc] initWithUUIDString:home.lastPathComponent]) {
        NSString *endpoint = containerSocketPath(home);
        if (endpoint) return endpoint;
    }
    // Same current IPC3 endpoint, not an older protocol or an authorization
    // fallback. Platform-authorized clients/Manager can use the global listener;
    // an ordinary sandbox still receives its real OS denial. Root-peer and
    // daemon PID/audit/build/scope checks below are unchanged.
    return IDHSessionSocketPath;
}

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
        if(remaining<=0){errno=ETIMEDOUT;return NO;}
        struct pollfd item={.fd=fd,.events=events};
        int result=poll(&item,1,(int)ceil(remaining*1000));
        if(result<0 && errno==EINTR)continue;
        if(result==0){errno=ETIMEDOUT;return NO;}
        if(result<0)return NO;
        if(item.revents & (events|POLLHUP))return YES;
        errno=(item.revents&POLLNVAL)?EBADF:EIO;return NO;
    } errno=ETIMEDOUT;return NO;
}
static BOOL transfer(int fd, void *bytes, size_t length, BOOL sending) {
    NSTimeInterval deadline=requestDeadline>0?requestDeadline:NSProcessInfo.processInfo.systemUptime+2;
    size_t offset=0;
    while(offset<length) {
        if(!waitReady(fd,sending?POLLOUT:POLLIN,deadline))return NO;
        char *buffer=(char *)bytes+offset;
        ssize_t count=sending?send(fd,buffer,length-offset,MSG_DONTWAIT):recv(fd,buffer,length-offset,MSG_DONTWAIT);
        if(count<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(count<=0){if(!count)errno=ECONNRESET;return NO;}offset+=(size_t)count;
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
    if (magic != IDH_SESSION_FRAME_MAGIC || !budget || !length || length > budget) {errno=EPROTO;return nil;}
    NSMutableData *json = [NSMutableData dataWithLength:length];
    if (!IDHSessionReadBytes(fd, json.mutableBytes, length)) return nil;
    id value = [NSJSONSerialization JSONObjectWithData:json options:0 error:NULL];
    if (![value isKindOfClass:NSDictionary.class] || frameClass(value) != kind) {errno=EPROTO;return nil;}
    return value;
}

BOOL IDHSessionWriteFrame(int fd, NSDictionary *response) {
    if (![response isKindOfClass:NSDictionary.class] || ![NSJSONSerialization isValidJSONObject:response]) {errno=EINVAL;return NO;}
    NSData *json = [NSJSONSerialization dataWithJSONObject:response options:0 error:NULL];
    uint32_t kind = frameClass(response);
    if (!json.length || json.length > frameBudget(kind)) {errno=EMSGSIZE;return NO;}
    uint32_t header[3] = {htonl(IDH_SESSION_FRAME_MAGIC), htonl(kind), htonl((uint32_t)json.length)};
    return IDHSessionWriteBytes(fd, header, sizeof(header)) &&
        IDHSessionWriteBytes(fd, json.bytes, json.length);
}

static _Thread_local const char *lastRequestStage;
static _Thread_local int lastRequestError;
static _Thread_local BOOL lastRequestTimeout;
static _Thread_local unsigned lastRequestBudget;

// Only the bounded startup RPC is observable; Agent/event traffic never logs here.
static unsigned loaderDiagnosticAttempt(NSDictionary *request) {
    if (![request[@"action"] isEqual:@"loader_bootstrap"]) return 0;
    static _Atomic unsigned issued;
    unsigned value=atomic_load_explicit(&issued,memory_order_relaxed);
    while(value<13) {
        if(atomic_compare_exchange_weak_explicit(&issued,&value,value+1,
                memory_order_relaxed,memory_order_relaxed))return value+1;
    }
    return 0;
}

static void logLoaderBootstrap(unsigned attempt,NSString *endpoint,const char *stage,
                               int error,BOOL timedOut,NSDictionary *reply) {
    if(!attempt)return;
    int savedError=errno;
    const char *endpointName=!endpoint?"unselected":
        ([endpoint isEqualToString:IDHSessionSocketPath]?"global":"container");
    const char *stageName=stage?:"reply";
    if(stage && !strcmp(stage,"read") && error==EPROTO)stageName="parse";
    const char *selection=loaderSelectionDiagnostic.selection?:"not_checked";
    int selectionError=loaderSelectionDiagnostic.error;
    // Copy only typed root policy booleans; malformed/absent fields are unknown.
    id ok=reply[@"ok"],scope=reply[@"scopeEnabled"];
    int replyOK=[ok isKindOfClass:NSNumber.class]?[ok boolValue]:-1;
    int scopeEnabled=[scope isKindOfClass:NSNumber.class]?[scope boolValue]:-1;
    pid_t pid=getpid();
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        os_log_with_type(OS_LOG_DEFAULT,OS_LOG_TYPE_DEFAULT,
            "[IOSDecryptHub] loader_bootstrap pid=%d attempt=%u endpoint=%{public}s container=%{public}s container_errno=%d stage=%{public}s errno=%d timeout=%d reply_ok=%d scopeEnabled=%d",
            pid,attempt,endpointName,selection,selectionError,stageName,error,(int)timedOut,replyOK,scopeEnabled);
    });
    errno=savedError;
}

NSDictionary *IDHSessionRequestFailureInfo(void) {
    if (!lastRequestStage) return nil;
    return @{@"stage":@(lastRequestStage), @"errno":@(lastRequestError),
             @"timeout":@(lastRequestTimeout), @"budgetMs":@(lastRequestBudget)};
}

NSDictionary *IDHSessionRequest(NSDictionary *request) { return IDHSessionRequestWithTimeout(request,2000); }
NSDictionary *IDHSessionRequestWithTimeout(NSDictionary *request, unsigned timeoutMs) {
    lastRequestStage="request";lastRequestError=EINVAL;lastRequestTimeout=NO;lastRequestBudget=timeoutMs;
    if (![request isKindOfClass:NSDictionary.class]) return nil;
    unsigned diagnosticAttempt=loaderDiagnosticAttempt(request);
    LoaderSelectionDiagnostic savedSelection=loaderSelectionDiagnostic;
    loaderSelectionDiagnostic=(LoaderSelectionDiagnostic){diagnosticAttempt?"not_checked":NULL,0};
    unsigned maximum=[request[@"action"] isEqual:@"device_request"]?IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS:2000U;
    if(!timeoutMs || timeoutMs>maximum){lastRequestStage="budget";
        logLoaderBootstrap(diagnosticAttempt,nil,lastRequestStage,lastRequestError,lastRequestTimeout,nil);
        loaderSelectionDiagnostic=savedSelection;
        return nil;}
    NSTimeInterval savedDeadline=requestDeadline;
    requestDeadline=NSProcessInfo.processInfo.systemUptime+(double)timeoutMs/1000;
    lastRequestStage="socket";
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if(fd<0){lastRequestError=errno;requestDeadline=savedDeadline;
        logLoaderBootstrap(diagnosticAttempt,nil,lastRequestStage,lastRequestError,lastRequestTimeout,nil);
        loaderSelectionDiagnostic=savedSelection;
        return nil;}
#if DH_DEVICE_SESSIONS
    dh_net_mark_internal_fd(fd);
#endif
    IDHSessionConfigureSocket(fd);
    NSDictionary *response=nil;
    NSString *selectedEndpoint=nil;
    @try {
        lastRequestStage="socket_setup";
        int flags=fcntl(fd,F_GETFL,0);
        if(flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)!=0)return nil;
        struct sockaddr_un address={.sun_family=AF_UNIX};
        selectedEndpoint=IDHSessionClientSocketPath();
        if(strlcpy(address.sun_path,selectedEndpoint.fileSystemRepresentation,sizeof(address.sun_path))>=sizeof(address.sun_path)){
            errno=ENAMETOOLONG;return nil;
        }
        lastRequestStage="connect";
        int connected=connect(fd,(void *)&address,sizeof(address));
        if(connected<0 && (errno==EINPROGRESS || errno==EWOULDBLOCK) && waitReady(fd,POLLOUT,requestDeadline)) {
            int error=0;socklen_t size=sizeof(error);
            if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size)==0){if(!error)connected=0;else errno=error;}
        }
        if(connected!=0)return nil;
        lastRequestStage="peer";
        uid_t uid;gid_t gid;
        if(getpeereid(fd,&uid,&gid)!=0)return nil;
        if(uid!=0){errno=EACCES;return nil;}
        if(NSProcessInfo.processInfo.systemUptime>=requestDeadline){errno=ETIMEDOUT;return nil;}
        NSMutableDictionary *message=[request mutableCopy];message[@"protocol"]=@(IDH_SESSION_PROTOCOL);
        lastRequestStage="write";
        if(!IDHSessionWriteFrame(fd,message))return nil;
        lastRequestStage="read";
        response=IDHSessionReadFrame(fd);
        if(response){lastRequestStage=NULL;lastRequestError=0;}
    } @finally {
        if(lastRequestStage){
            lastRequestTimeout=errno==ETIMEDOUT || NSProcessInfo.processInfo.systemUptime>=requestDeadline;
            lastRequestError=lastRequestTimeout?ETIMEDOUT:errno;
        }
        close(fd);requestDeadline=savedDeadline;
        logLoaderBootstrap(diagnosticAttempt,selectedEndpoint,lastRequestStage,lastRequestError,lastRequestTimeout,response);
        loaderSelectionDiagnostic=savedSelection;
    }
    return response;
}
