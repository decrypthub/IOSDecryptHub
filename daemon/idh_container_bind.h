// Private C-only relative AF_UNIX bind. No ObjC/DB/exec in the fork child.
#ifndef IDH_CONTAINER_BIND_H
#define IDH_CONTAINER_BIND_H
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <dispatch/dispatch.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define IDH_CONTAINER_BIND_MAGIC 0x49444333U
#define IDH_CONTAINER_BIND_WAIT_MS 250
struct IDHContainerBindReply { uint32_t magic; int error; struct stat identity; };
static int idh_bind_socket_identity(int directory,struct stat *info) {
    if(fstatat(directory,"s",info,AT_SYMLINK_NOFOLLOW)!=0)return 0;
    if(!S_ISSOCK(info->st_mode) || info->st_uid!=0 || (info->st_mode&0777)!=0666){errno=EPERM;return 0;}
    return 1;
}
static void idh_bind_child(int directory,int channel) __attribute__((noreturn));
static void idh_bind_child(int directory,int channel) {
    struct IDHContainerBindReply reply;memset(&reply,0,sizeof(reply));reply.magic=IDH_CONTAINER_BIND_MAGIC;
    int listener=-1;
    if(fchdir(directory)!=0)reply.error=errno;
    if(!reply.error) {
        // Only this short-lived child changes cwd/umask. The daemon never does.
        umask(0111);
        listener=socket(AF_UNIX,SOCK_STREAM,0);
        if(listener<0)reply.error=errno;
    }
    if(!reply.error) {
        struct sockaddr_un address;memset(&address,0,sizeof(address));address.sun_family=AF_UNIX;
        memcpy(address.sun_path,"s",2);
        if(bind(listener,(struct sockaddr *)&address,sizeof(address))!=0 ||
           listen(listener,8)!=0 || !idh_bind_socket_identity(directory,&reply.identity))
            reply.error=errno?errno:EPERM;
    }
    struct iovec iov={&reply,sizeof(reply)};
    char ancillary[CMSG_SPACE(sizeof(int))];memset(ancillary,0,sizeof(ancillary));
    struct msghdr message;memset(&message,0,sizeof(message));message.msg_iov=&iov;message.msg_iovlen=1;
    if(!reply.error) {
        message.msg_control=ancillary;message.msg_controllen=sizeof(ancillary);
        struct cmsghdr *control=CMSG_FIRSTHDR(&message);
        control->cmsg_level=SOL_SOCKET;control->cmsg_type=SCM_RIGHTS;control->cmsg_len=CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(control),&listener,sizeof(listener));
    }
    ssize_t sent;do { sent=sendmsg(channel,&message,0); } while(sent<0 && errno==EINTR);
    if(listener>=0)close(listener);
    close(channel);
    _exit(sent==(ssize_t)sizeof(reply) && !reply.error?0:1);
}
static int idh_bind_receive(int channel,struct IDHContainerBindReply *reply) {
    // Cover XNU's whole single-rights-message limit before externalization;
    // a smaller buffer can leak descriptors whose numbers are not copied out.
    // Sender is our private child and sends exactly one FD; extra FDs are rejected.
    char ancillary[CMSG_SPACE(512*sizeof(int))];memset(ancillary,0,sizeof(ancillary));memset(reply,0,sizeof(*reply));
    struct iovec iov={reply,sizeof(*reply)};
    struct msghdr message;memset(&message,0,sizeof(message));message.msg_iov=&iov;message.msg_iovlen=1;
    message.msg_control=ancillary;message.msg_controllen=sizeof(ancillary);
    ssize_t length=recvmsg(channel,&message,MSG_DONTWAIT);int receiveError=errno;
    if(length<0){errno=receiveError;return -1;}
    size_t controlBytes=message.msg_controllen;
    if(controlBytes>sizeof(ancillary))controlBytes=sizeof(ancillary);
    struct msghdr bounded=message;bounded.msg_controllen=(socklen_t)controlBytes;
    int received=-1,malformed=message.msg_controllen>sizeof(ancillary);unsigned count=0;
    for(struct cmsghdr *control=CMSG_FIRSTHDR(&bounded);control;control=CMSG_NXTHDR(&bounded,control)) {
        unsigned char *at=(unsigned char *)control,*begin=(unsigned char *)ancillary;
        if(at<begin || (size_t)(at-begin)>controlBytes || controlBytes-(size_t)(at-begin)<sizeof(*control)){malformed=1;break;}
        size_t remaining=controlBytes-(size_t)(at-begin);
        if(control->cmsg_len<CMSG_LEN(0)){malformed=1;break;}
        size_t declared=control->cmsg_len-CMSG_LEN(0);
        size_t available=remaining>=CMSG_LEN(0)?remaining-CMSG_LEN(0):0;
        size_t bytes=declared<available?declared:available;
        if(control->cmsg_len>remaining || declared%sizeof(int))malformed=1;
        if(control->cmsg_level==SOL_SOCKET && control->cmsg_type==SCM_RIGHTS) {
            for(size_t offset=0;offset+sizeof(int)<=bytes;offset+=sizeof(int)) {
                int fd;memcpy(&fd,(char *)CMSG_DATA(control)+offset,sizeof(fd));
                if(fd<0){malformed=1;continue;}
                if(!count)received=fd;else close(fd);count++;
            }
        } else malformed=1;
        if(control->cmsg_len>remaining)break; // Never traverse or close past returned control bytes.
    }
    if(length!=(ssize_t)sizeof(*reply) || malformed || (message.msg_flags&(MSG_CTRUNC|MSG_TRUNC)) ||
       reply->magic!=IDH_CONTAINER_BIND_MAGIC || reply->error || count!=1) {
        if(received>=0)close(received);
        errno=reply->magic==IDH_CONTAINER_BIND_MAGIC && reply->error?reply->error:EPROTO;return -1;
    }
    return received;
}
// A still-unreaped child reserves its exact retained directory. Other scopes
// remain refreshable; the same directory cannot be rebound or reaped across jobs.
struct IDHBindReservation { dev_t device; ino_t inode; int used; int quarantinedFD; pid_t quarantinedPID; int quarantineError; };
static struct IDHBindReservation idh_bind_pending[64];
static pthread_mutex_t idh_bind_pending_lock=PTHREAD_MUTEX_INITIALIZER;
static int idh_bind_reserve(int directory) {
    struct stat info;if(fstat(directory,&info)!=0)return -1;
    if(!S_ISDIR(info.st_mode) || info.st_uid!=0 || (info.st_mode&0777)!=0755){errno=EPERM;return -1;}
    pthread_mutex_lock(&idh_bind_pending_lock);int slot=-1;
    for(int i=0;i<64;i++) {
        if(idh_bind_pending[i].used && idh_bind_pending[i].device==info.st_dev && idh_bind_pending[i].inode==info.st_ino) {
            pthread_mutex_unlock(&idh_bind_pending_lock);errno=EINPROGRESS;return -1;
        }
        if(!idh_bind_pending[i].used && slot<0)slot=i;
    }
    if(slot>=0)idh_bind_pending[slot]=(struct IDHBindReservation){.device=info.st_dev,.inode=info.st_ino,.used=1,.quarantinedFD=-1};
    pthread_mutex_unlock(&idh_bind_pending_lock);if(slot<0)errno=EMFILE;return slot;
}
static void idh_bind_release(int slot) {
    pthread_mutex_lock(&idh_bind_pending_lock);idh_bind_pending[slot].used=0;pthread_mutex_unlock(&idh_bind_pending_lock);
}
// Unknown wait errors do not prove death. Retain an explicit, bounded slot/FD
// instead of cleaning a live child's path or losing the ownership record.
static void idh_bind_quarantine(int slot,int directory,pid_t child,int error) {
    pthread_mutex_lock(&idh_bind_pending_lock);
    idh_bind_pending[slot].quarantinedFD=directory;
    idh_bind_pending[slot].quarantinedPID=child;
    idh_bind_pending[slot].quarantineError=error;
    pthread_mutex_unlock(&idh_bind_pending_lock);
    fprintf(stderr,"idhjd: native container bind quarantined slot=%d errno=%d; service restart required\n",slot,error);
}
static void idh_bind_cleanup(int directory) {
    // The caller verified this root-only domain was empty before our child, and
    // holds a directory reservation until after child death and this cleanup.
    struct stat abandoned;if(idh_bind_socket_identity(directory,&abandoned))unlinkat(directory,"s",0);
}
static long idh_bind_elapsed(struct timespec start) {
    struct timespec now;clock_gettime(CLOCK_MONOTONIC,&now);
    return (now.tv_sec-start.tv_sec)*1000+(now.tv_nsec-start.tv_nsec)/1000000;
}
static int idh_bind_container_listener(int directory,struct stat *identity) {
    int savedEntryError=errno;
    int reservation=idh_bind_reserve(directory);if(reservation<0)return -1;
    struct stat occupied;int present=fstatat(directory,"s",&occupied,AT_SYMLINK_NOFOLLOW);
    if(present==0 || errno!=ENOENT) {
        int error=present==0?EEXIST:errno;idh_bind_release(reservation);errno=error;return -1;
    }
    int cleanup=dup(directory);
    if(cleanup<0){int error=errno;idh_bind_release(reservation);errno=error;return -1;}
    if(fcntl(cleanup,F_SETFD,FD_CLOEXEC)!=0) {
        int error=errno;close(cleanup);idh_bind_release(reservation);errno=error;return -1;
    }
    int channels[2];if(socketpair(AF_UNIX,SOCK_DGRAM,0,channels)!=0) {
        int error=errno;close(cleanup);idh_bind_release(reservation);errno=error;return -1;
    }
    if(fcntl(channels[0],F_SETFD,FD_CLOEXEC)!=0 || fcntl(channels[1],F_SETFD,FD_CLOEXEC)!=0) {
        int error=errno;close(channels[0]);close(channels[1]);close(cleanup);idh_bind_release(reservation);errno=error;return -1;
    }
    // This module must own reaping of its children. Do not change a process-wide
    // signal policy or risk signaling a PID already auto-reaped/reused elsewhere.
    struct sigaction childDisposition;
    if(sigaction(SIGCHLD,NULL,&childDisposition)!=0 || childDisposition.sa_handler!=SIG_DFL ||
       (childDisposition.sa_flags&SA_NOCLDWAIT)) {
        close(channels[0]);close(channels[1]);close(cleanup);idh_bind_release(reservation);errno=ENOTSUP;return -1;
    }
    struct timespec start;clock_gettime(CLOCK_MONOTONIC,&start);
    pid_t child=fork();
    if(child==0){close(channels[0]);idh_bind_child(directory,channels[1]);}
    int forkError=errno;close(channels[1]);
    if(child<0){close(channels[0]);close(cleanup);idh_bind_release(reservation);errno=forkError;return -1;}
    struct pollfd item={.fd=channels[0],.events=POLLIN};int ready;
    do {
        int remaining=IDH_CONTAINER_BIND_WAIT_MS-(int)idh_bind_elapsed(start);
        if(remaining<=0){ready=0;break;}
        ready=poll(&item,1,remaining);
    } while(ready<0 && errno==EINTR);
    struct IDHContainerBindReply reply;memset(&reply,0,sizeof(reply));
    int listener=ready>0?idh_bind_receive(channels[0],&reply):-1;
    int error=listener<0?(ready==0?ETIMEDOUT:errno):0;close(channels[0]);
    int status=0;pid_t reaped=0;
    // Transfer AND child completion share the original deadline. No blocking
    // waitpid is permitted on the serial transport worker, even after sendmsg.
    for(;;) {
        reaped=waitpid(child,&status,WNOHANG);
        if(reaped==child || (reaped<0 && errno!=EINTR))break;
        if(idh_bind_elapsed(start)>=IDH_CONTAINER_BIND_WAIT_MS)break;
        struct timespec pause={.tv_sec=0,.tv_nsec=1000000};nanosleep(&pause,NULL);
    }
    if(reaped<0 && errno==EINTR)reaped=0; // Deadline interrupted, still our unreaped child.
    if(reaped<0) {
        int waitError=errno;
        if(listener>=0)close(listener);
        if(waitError==ECHILD) {
            // Already reaped: never wait/signal this numeric PID again.
            idh_bind_cleanup(cleanup);close(cleanup);idh_bind_release(reservation);
        } else idh_bind_quarantine(reservation,cleanup,child,waitError);
        errno=waitError;return -1;
    }
    if(reaped!=child) {
        if(listener>=0){close(listener);listener=-1;}
        error=ETIMEDOUT;
        kill(child,SIGKILL); // Kernel confirmed this unreaped child; no auto-reaper permitted above.
        // Keep BOTH the dirFD and reservation until confirmed death. A delayed
        // child cannot race a later bind or unlink a later listener. Reaping is
        // off the transport/state/UI queues; the bounded reservation cap remains.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
            int childStatus;pid_t done;
            do { done=waitpid(child,&childStatus,0); } while(done<0 && errno==EINTR);
            if(done==child || (done<0 && errno==ECHILD)) {
                idh_bind_cleanup(cleanup);close(cleanup);idh_bind_release(reservation);
            } else idh_bind_quarantine(reservation,cleanup,child,errno);
        });
        errno=error;return -1;
    }
    if(listener>=0) {
        int type=0;socklen_t size=sizeof(type);
        struct stat actual;struct sockaddr_un address;socklen_t addressSize=sizeof(address);memset(&address,0,sizeof(address));
        // The trusted child sends a descriptor only after listen() succeeds.
        // SO_ACCEPTCONN is a socket state flag but this Darwin AF_UNIX getter
        // returned ENOPROTOOPT in the real kernel fixture; do not query it.
        if(!WIFEXITED(status) || WEXITSTATUS(status)!=0 ||
           fcntl(listener,F_SETFD,FD_CLOEXEC)!=0 ||
           getsockopt(listener,SOL_SOCKET,SO_TYPE,&type,&size)!=0 || type!=SOCK_STREAM ||
           getsockname(listener,(struct sockaddr *)&address,&addressSize)!=0 ||
           addressSize>sizeof(address) || address.sun_family!=AF_UNIX ||
           !memchr(address.sun_path,0,sizeof(address.sun_path)) || strcmp(address.sun_path,"s")!=0 ||
           !idh_bind_socket_identity(directory,&actual) ||
           actual.st_dev!=reply.identity.st_dev || actual.st_ino!=reply.identity.st_ino) {
            error=EPROTO;close(listener);listener=-1;
        } else *identity=actual;
    }
    if(listener<0)idh_bind_cleanup(directory);
    close(cleanup);idh_bind_release(reservation);
    errno=listener<0?(error?error:EPROTO):savedEntryError;return listener;
}
#endif
