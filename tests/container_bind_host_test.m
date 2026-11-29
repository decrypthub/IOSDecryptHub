// Actual Darwin AF_UNIX/fork/SCM_RIGHTS, with explicit UID metadata seam only.
// Runs as the existing Mac user: NOT a root/sandbox or Agent acceptance test.
#import <Foundation/Foundation.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
static int fault,waitCalls,killCalls;
static pid_t lastChild;
static int fake_stat(int fd,struct stat *s){int r=fstat(fd,s);if(!r && s->st_uid==getuid() && fault!=12)s->st_uid=0;return r;}
static int fake_statat(int fd,const char *p,struct stat *s,int flags){int r=fstatat(fd,p,s,flags);if(!r && s->st_uid==getuid())s->st_uid=0;return r;}
static pid_t fake_fork(void){if(fault==1){errno=EAGAIN;return -1;}pid_t p=fork();if(p>0)lastChild=p;return p;}
static int fake_fchdir(int fd){if(fault==5)raise(SIGSTOP);return fchdir(fd);}
static int fake_listen(int fd,int n){if(fault==2){errno=EACCES;return -1;}return listen(fd,n);}
static ssize_t fake_sendmsg(int fd,const struct msghdr *m,int flags){
    struct msghdr copy=*m;char rights[CMSG_SPACE(8*sizeof(int))];
    if(fault==3){copy.msg_control=NULL;copy.msg_controllen=0;}
    if(fault==7 || fault==8){
        int original;memcpy(&original,CMSG_DATA(CMSG_FIRSTHDR((struct msghdr *)m)),sizeof(original));
        memset(rights,0,sizeof(rights));unsigned count=fault==7?2:8;copy.msg_control=rights;copy.msg_controllen=CMSG_SPACE(count*sizeof(int));
        struct cmsghdr *c=CMSG_FIRSTHDR(&copy);c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;c->cmsg_len=CMSG_LEN(count*sizeof(int));
        for(unsigned i=0;i<count;i++)memcpy((char *)CMSG_DATA(c)+i*sizeof(int),&original,sizeof(int));
    }
    ssize_t r=sendmsg(fd,&copy,flags);if(fault==4 && r>=0)raise(SIGSTOP);return r;
}
static pid_t fake_waitpid(pid_t p,int *s,int options){
    waitCalls++;
    if(fault==9){pid_t r;do{r=waitpid(p,s,0);}while(r<0 && errno==EINTR);errno=ECHILD;return -1;}
    if(fault==10){errno=EIO;return -1;}
    return waitpid(p,s,options);
}
static int fake_kill(pid_t p,int sig){killCalls++;return kill(p,sig);}
static ssize_t fake_recvmsg(int fd,struct msghdr *m,int flags){ssize_t r=recvmsg(fd,m,flags);if(r>=0 && fault==13)m->msg_flags|=MSG_CTRUNC;return r;}
#define recvmsg fake_recvmsg
#define fstat fake_stat
#define fstatat fake_statat
#define fork fake_fork
#define fchdir fake_fchdir
#define listen fake_listen
#define sendmsg fake_sendmsg
#define waitpid fake_waitpid
#define kill fake_kill
#include "idh_container_bind.h"
#undef recvmsg
#undef fstat
#undef fstatat
#undef fork
#undef fchdir
#undef listen
#undef sendmsg
#undef waitpid
#undef kill
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL line=%d expression=%s errno=%d\n",__LINE__,#x,errno);exit(1);}}while(0)
static int checks;
static void pass(const char *s){checks++;printf("PASS %s\n",s);fflush(stdout);}
static int descriptors(void){int n=0;for(int i=0;i<1024;i++)if(fcntl(i,F_GETFD)>=0)n++;return n;}
static unsigned reservations(void){unsigned n=0;pthread_mutex_lock(&idh_bind_pending_lock);for(int i=0;i<64;i++)n+=idh_bind_pending[i].used!=0;pthread_mutex_unlock(&idh_bind_pending_lock);return n;}
static void settle(void){for(int i=0;i<5000 && reservations();i++)usleep(1000);CHECK(reservations()==0);}
static int fixture(char *path,const char *root,const char *name){snprintf(path,PATH_MAX,"%s/%s",root,name);CHECK(mkdir(path,0755)==0);CHECK(chmod(path,0755)==0);int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);CHECK(fd>=0);return fd;}
static void missing(int fd){struct stat s;CHECK(fstatat(fd,"s",&s,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT);}
static void failure_case(const char *root,int mode,int expected,const char *name){
    char path[PATH_MAX];int directory=fixture(path,root,name);fault=mode;waitCalls=killCalls=0;int before=descriptors();
    struct stat identity;struct timespec start;clock_gettime(CLOCK_MONOTONIC,&start);int listener=idh_bind_container_listener(directory,&identity);int error=errno;long elapsed=idh_bind_elapsed(start);
    CHECK(listener<0 && error==expected);CHECK(elapsed<1500);fault=0;settle();missing(directory);CHECK(descriptors()==before);close(directory);pass(name);
}
int main(void){@autoreleasepool{
    printf("HOST_KERNEL_REAL_UID=%u OWNER_FIELDS_EXPLICIT_TEST_SEAM_NOT_ROOT_OR_SANDBOX\n",getuid());
    struct sigaction original;CHECK(sigaction(SIGCHLD,NULL,&original)==0 && original.sa_handler==SIG_DFL);
    dispatch_semaphore_t warm=dispatch_semaphore_create(0);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{dispatch_semaphore_signal(warm);});dispatch_semaphore_wait(warm,DISPATCH_TIME_FOREVER);
    char root[]="/tmp/idh-host-bind-XXXXXX";CHECK(mkdtemp(root));char cwd[PATH_MAX],after[PATH_MAX];CHECK(getcwd(cwd,sizeof(cwd)));
    mode_t mask=umask(0077);umask(mask);
    char path[PATH_MAX];int directory=fixture(path,root,"positive");struct stat identity;int before=descriptors();errno=ERANGE;
    int listener=idh_bind_container_listener(directory,&identity);CHECK(listener>=0 && errno==ERANGE);CHECK(S_ISSOCK(identity.st_mode) && (identity.st_mode&0777)==0666);
    char socketPath[PATH_MAX];snprintf(socketPath,sizeof(socketPath),"%s/s",path);struct sockaddr_un address={.sun_family=AF_UNIX};CHECK(strlen(socketPath)<sizeof(address.sun_path));strcpy(address.sun_path,socketPath);
    int client=socket(AF_UNIX,SOCK_STREAM,0);CHECK(client>=0 && connect(client,(void *)&address,sizeof(address))==0);int peer=accept(listener,NULL,NULL);CHECK(peer>=0);CHECK(write(client,"IPC3",4)==4);char value[4];CHECK(read(peer,value,4)==4 && memcmp(value,"IPC3",4)==0);close(client);close(peer);close(listener);CHECK(unlinkat(directory,"s",0)==0);CHECK(descriptors()==before);close(directory);pass("actual_relative_bind_fd_transfer_and_unix_bytes");
    CHECK(getcwd(after,sizeof(after)) && !strcmp(cwd,after));mode_t got=umask(mask);CHECK(got==mask);pass("parent_cwd_umask_unchanged");
    char moved[PATH_MAX],victim[PATH_MAX];directory=fixture(path,root,"rename");snprintf(moved,sizeof(moved),"%s/moved",root);CHECK(rename(path,moved)==0);CHECK(mkdir((snprintf(victim,sizeof(victim),"%s/victim",root),victim),0755)==0);CHECK(symlink(victim,path)==0);
    listener=idh_bind_container_listener(directory,&identity);CHECK(listener>=0);int v=open(victim,O_RDONLY|O_DIRECTORY);CHECK(v>=0);missing(v);close(v);CHECK(unlinkat(directory,"s",0)==0);close(listener);close(directory);pass("retained_dir_rename_symlink_does_not_bind_victim");
    failure_case(root,1,EAGAIN,"fork_failure_no_fd_or_path_leak");failure_case(root,2,EACCES,"listen_errno_and_own_socket_cleanup");failure_case(root,3,EPROTO,"missing_rights_rejected");failure_case(root,7,EPROTO,"multiple_rights_closed_rejected");failure_case(root,8,EPROTO,"eight_rights_fully_received_closed_rejected");
    failure_case(root,13,EPROTO,"explicit_truncated_flag_rejects_and_closes_returned_fd");
    failure_case(root,4,ETIMEDOUT,"child_stops_after_send_bounded_reap_cleanup");failure_case(root,5,ETIMEDOUT,"child_stops_before_bind_bounded_reap_cleanup");
    directory=fixture(path,root,"echild");fault=9;waitCalls=killCalls=0;listener=idh_bind_container_listener(directory,&identity);CHECK(listener<0 && errno==ECHILD && waitCalls==1 && killCalls==0);fault=0;missing(directory);close(directory);pass("echild_never_rewaits_or_signals_numeric_pid");
    directory=fixture(path,root,"unknown");fault=10;listener=idh_bind_container_listener(directory,&identity);CHECK(listener<0 && errno==EIO && reservations()==1);fault=0;
    int slot=-1;for(int i=0;i<64;i++)if(idh_bind_pending[i].used)slot=i;CHECK(slot>=0 && idh_bind_pending[slot].quarantinedPID==lastChild && idh_bind_pending[slot].quarantineError==EIO);
    int status;CHECK(waitpid(lastChild,&status,0)==lastChild);idh_bind_cleanup(idh_bind_pending[slot].quarantinedFD);close(idh_bind_pending[slot].quarantinedFD);idh_bind_release(slot);missing(directory);close(directory);pass("unknown_wait_quarantines_until_test_owned_child_death");
    directory=fixture(path,root,"preexisting");int keep=openat(directory,"s",O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(keep>=0 && write(keep,"KEEP",4)==4);close(keep);listener=idh_bind_container_listener(directory,&identity);CHECK(listener<0 && errno==EEXIST);keep=openat(directory,"s",O_RDONLY);CHECK(keep>=0 && read(keep,value,4)==4 && !memcmp(value,"KEEP",4));close(keep);close(directory);pass("preexisting_file_unchanged");
    directory=fixture(path,root,"policy");struct sigaction ignored=original;ignored.sa_handler=SIG_IGN;CHECK(sigaction(SIGCHLD,&ignored,NULL)==0);listener=idh_bind_container_listener(directory,&identity);CHECK(listener<0 && errno==ENOTSUP);struct sigaction checked;CHECK(sigaction(SIGCHLD,NULL,&checked)==0 && checked.sa_handler==SIG_IGN);CHECK(sigaction(SIGCHLD,&original,NULL)==0);missing(directory);close(directory);pass("existing_sigchld_policy_refused_not_changed");
    failure_case(root,12,EPERM,"wrong_owner_metadata_refused");CHECK(reservations()==0);
    printf("SUMMARY pass=%d fail=0 boundary=owner_metadata_seam_root_permission_and_App_sandbox_NOT_TESTED fixture=%s\n",checks,root);return 0;
}}
