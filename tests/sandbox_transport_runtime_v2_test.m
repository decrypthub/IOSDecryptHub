// v2: verify UID501 HOME capability/setup before any attack/assertion.
// v1 SHA70bc05...98b4 and its first four physical results remain untouched.
#import <Foundation/Foundation.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>
// Fresh mkdtemp/chdir confines these constants; no installed IPC paths are used.
NSString *const IDHSessionSocketPath=@"listener.sock";
NSString *const IDHSessionStateDirectory=@"state";
NSString *const IDHSessionModePath=@"state/enabled";
NSString *const IDHSessionRemotePath=@"state/remote";
static int __attribute__((unused)) test_mkdirat(int,const char *,mode_t);
static int __attribute__((unused)) test_renameatx(int,const char *,int,const char *,unsigned);
#define mkdirat test_mkdirat
#define renameatx_np test_renameatx
#ifndef IDH_SANDBOX_TRANSPORT_SOURCE
#define IDH_SANDBOX_TRANSPORT_SOURCE "../daemon/idh_container_transport.m"
#endif
#include IDH_SANDBOX_TRANSPORT_SOURCE
#undef mkdirat
#undef renameatx_np
static char rootPath[PATH_MAX];static int listener=-1;
static struct stat listenerIdentity;static unsigned passCount,failCount,skipCount;
static int gateOut=-1,gateIn=-1;static int armed,reached,gateFailed;
static const char payload[]="IDH_OWNED_UID501_CANARY\n";
static void check(BOOL ok,const char *name){printf("%s %s errno=%d\n",ok?"PASS":"FAIL",name,errno);if(ok)passCount++;else failCount++;fflush(stdout);}
static void skip(const char *name){printf("SKIP %s\n",name);skipCount++;fflush(stdout);}
static void mkpipe(int p[2]){if(pipe(p)){perror("pipe");exit(2);}}
static int one(int fd,char *c,BOOL sendIt){struct pollfd p={fd,sendIt?POLLOUT:POLLIN,0};int rc;do{rc=poll(&p,1,5000);}while(rc<0&&errno==EINTR);if(rc<=0){errno=ETIMEDOUT;return -1;}ssize_t n;do{n=sendIt?write(fd,c,1):read(fd,c,1);}while(n<0&&errno==EINTR);return n==1?0:-1;}
static void barrier(int fd,char kind){struct stat s;if(!armed||fstat(fd,&s)||s.st_uid!=501)return;armed=0;reached=1;char ack=0;if(one(gateOut,&kind,YES)||one(gateIn,&ack,NO)||ack!='A')gateFailed=1;}
static int test_mkdirat(int fd,const char *name,mode_t mode){int rc=mkdirat(fd,name,mode),e=errno;if(!rc&&!strcmp(name,".idh3"))barrier(fd,'M');errno=e;return rc;}
static int test_renameatx(int f,const char *a,int t,const char *b,unsigned flags){int e=errno;if(!strcmp(b,".idh3"))barrier(t,'R');errno=e;return renameatx_np(f,a,t,b,flags);}
typedef struct{int code,error,stage,setupOK;uid_t uid,peer;unsigned moves;unsigned long long homeDev,homeIno;} Child;
static BOOL mobile(void){return setgroups(0,NULL)==0&&setgid(501)==0&&setuid(501)==0&&geteuid()==501;}
static void report(int fd,Child c){write(fd,&c,sizeof(c));close(fd);_exit(c.code==77?77:0);}
static Child join(pid_t pid,int fd){Child c={.code=88};struct pollfd p={fd,POLLIN,0};if(poll(&p,1,7000)>0){if(read(fd,&c,sizeof(c))!=(ssize_t)sizeof(c))c.code=88;}else{kill(pid,SIGKILL);c.error=ETIMEDOUT;}close(fd);int s=0;pid_t got;do{got=waitpid(pid,&s,0);}while(got<0&&errno==EINTR);if(got!=pid||!WIFEXITED(s)||WEXITSTATUS(s)!=0){if(c.code!=77)c.code=89;}return c;}
static pid_t forked(void){pid_t p=fork();if(p<0){perror("fork");exit(2);}return p;}
static int ownedHomeFD(NSString *h,struct stat *identity){
    int fd=open(h.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(fd<0||fstat(fd,identity)||!S_ISDIR(identity->st_mode)||identity->st_uid!=501||(identity->st_mode&0700)!=0700){int e=errno;if(fd>=0)close(fd);errno=e?e:EPERM;check(NO,"PARENT_SETUP_owned_uid501_HOME_fd");return -1;}return fd;
}
static int enterMobileHome(int inherited,const struct stat *expected,Child *c){
    c->stage=1;
    if(!mobile()){c->code=101;c->error=errno;c->uid=geteuid();return -1;}c->uid=geteuid();
    c->stage=2;if(fchdir(inherited)){c->code=102;c->error=errno;return -1;}
    c->stage=3;int fd=open(".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    if(fd<0){c->code=103;c->error=errno;return -1;}
    struct stat actual;c->stage=4;
    if(fstat(fd,&actual)||!S_ISDIR(actual.st_mode)||actual.st_uid!=501||actual.st_dev!=expected->st_dev||actual.st_ino!=expected->st_ino){c->code=104;c->error=errno?errno:ESTALE;close(fd);return -1;}
    c->homeDev=(unsigned long long)actual.st_dev;c->homeIno=(unsigned long long)actual.st_ino;
    c->stage=5;if(access(".",R_OK|W_OK|X_OK)){c->code=105;c->error=errno;close(fd);return -1;}
    c->setupOK=1;c->stage=0;return fd;
}
static void childSetup(const char *name,Child c){printf("CHILD_SETUP case=%s ok=%d stage=%d uid=%u dev=%llu ino=%llu code=%d errno=%d moves=%u\n",name,c.setupOK,c.stage,(unsigned)c.uid,c.homeDev,c.homeIno,c.code,c.error,c.moves);fflush(stdout);}
static NSString *newHome(const char *name){char p[PATH_MAX];snprintf(p,sizeof(p),"%s/%s",rootPath,name);if(mkdir(p,0700)||chown(p,501,501)||chmod(p,0700)){perror("HOME");exit(2);}return @(p);}
static BOOL addr(const char *p,struct sockaddr_un *a){memset(a,0,sizeof(*a));a->sun_family=AF_UNIX;if(strlen(p)>=sizeof(a->sun_path)){errno=ENAMETOOLONG;return NO;}strlcpy(a->sun_path,p,sizeof(a->sun_path));return YES;}
static BOOL makeCanary(const char *p,struct stat *s){int fd=open(p,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0600);if(fd<0)return NO;BOOL ok=write(fd,payload,sizeof(payload)-1)==(ssize_t)(sizeof(payload)-1)&&fchown(fd,501,501)==0&&fstat(fd,s)==0;close(fd);return ok;}
static BOOL canary(const char *p,struct stat *old){int fd=open(p,O_RDONLY|O_NOFOLLOW);if(fd<0)return NO;struct stat s;char b[64];ssize_t n=read(fd,b,sizeof(b));BOOL ok=fstat(fd,&s)==0&&s.st_dev==old->st_dev&&s.st_ino==old->st_ino&&s.st_uid==501&&(s.st_mode&0777)==0600&&s.st_nlink==1&&n==(ssize_t)(sizeof(payload)-1)&&!memcmp(b,payload,sizeof(payload)-1);close(fd);return ok;}
static void connectCase(NSString *h,int dir){
    struct stat hi;int inherited=ownedHomeFD(h,&hi);if(inherited<0)return;int p[2];mkpipe(p);pid_t pid=forked();
    if(!pid){close(p[0]);close(listener);Child c={0};int hf=enterMobileHome(inherited,&hi,&c);close(inherited);if(hf<0)report(p[1],c);
        struct sockaddr_un a;int fd=socket(AF_UNIX,SOCK_STREAM,0);uid_t uid=999;gid_t gid;c.stage=20;
        if(fd<0||!addr(".idh3/s",&a)||connect(fd,(void*)&a,sizeof(a))||getpeereid(fd,&uid,&gid)){c.code=1;c.error=errno;}else{c.peer=uid;char b='X';if(one(fd,&b,YES)||one(fd,&b,NO)||b!='Y'||uid!=0){c.code=2;c.error=errno;}else c.stage=0;}
        if(fd>=0)close(fd);close(hf);report(p[1],c);
    }close(inherited);close(p[1]);struct pollfd ready={listener,POLLIN,0};BOOL accepted=NO;
    if(poll(&ready,1,6000)>0){int fd=accept(listener,NULL,NULL);if(fd>=0){uid_t uid;gid_t gid;char b=0;accepted=getpeereid(fd,&uid,&gid)==0&&uid==501&&one(fd,&b,NO)==0&&b=='X';b='Y';accepted=one(fd,&b,YES)==0&&accepted;close(fd);}}
    Child c=join(pid,p[0]);childSetup("connect",c);check(accepted&&c.setupOK&&c.code==0&&c.uid==501&&c.peer==0,"uid501_connects_real_uid0_listener_after_HOME_setup");struct stat st;check(fstatat(dir,"s",&st,AT_SYMLINK_NOFOLLOW)==0&&sameSocket(&st,&listenerIdentity),"alias_is_real_listener_inode");
}
static void denyMutation(NSString *h,int dir){
    struct stat hi,di;int inherited=ownedHomeFD(h,&hi);if(inherited<0)return;if(fstat(dir,&di)){close(inherited);check(NO,"PARENT_SETUP_endpoint_identity");return;}
    char own[PATH_MAX];snprintf(own,sizeof(own),"%s/canary",h.fileSystemRepresentation);struct stat old;check(makeCanary(own,&old),"prepare_uid501_canary");int p[2];mkpipe(p);pid_t pid=forked();
    if(!pid){close(p[0]);close(listener);Child c={0};int hf=enterMobileHome(inherited,&hi,&c);close(inherited);if(hf<0)report(p[1],c);
        c.stage=6;int mobileDir=openat(hf,".idh3",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);struct stat got;
        if(mobileDir<0||fstat(mobileDir,&got)||got.st_dev!=di.st_dev||got.st_ino!=di.st_ino||got.st_uid!=0){c.code=106;c.error=errno?errno:ESTALE;c.setupOK=0;if(mobileDir>=0)close(mobileDir);close(hf);report(p[1],c);}
        c.stage=0;int a=renameat(hf,"canary",mobileDir,"s"),ea=errno;int b=unlinkat(mobileDir,"s",0),eb=errno;int d=renameat(mobileDir,"s",hf,"stolen"),ed=errno;
        c.code=(a<0&&(ea==EACCES||ea==EPERM)&&b<0&&(eb==EACCES||eb==EPERM)&&d<0&&(ed==EACCES||ed==EPERM))?0:1;c.error=ed;c.moves=3;close(mobileDir);close(hf);report(p[1],c);
    }close(inherited);close(p[1]);Child c=join(pid,p[0]);childSetup("deny-mutation",c);check(c.setupOK&&c.code==0&&c.uid==501&&c.moves==3,"uid501_cannot_replace_unlink_or_move_s_after_valid_setup");check(canary(own,&old),"denied_mutations_keep_canary_bytes_inode_mode");
}
static void collisions(void){
    for(unsigned kind=0;kind<3;kind++){
        char name[32];snprintf(name,sizeof(name),"collision-%u",kind);NSString *h=newHome(name);char blocked[PATH_MAX],file[PATH_MAX];snprintf(blocked,sizeof(blocked),"%s/.idh3",h.fileSystemRepresentation);struct stat before,after,identity={0};
        if(kind==0){mkdir(blocked,0700);chown(blocked,501,501);chmod(blocked,0700);snprintf(file,sizeof(file),"%s/canary",blocked);check(makeCanary(file,&identity),"prepare_preexisting_uid501_directory");}
        else if(kind==1){strlcpy(file,blocked,sizeof(file));check(makeCanary(file,&identity),"prepare_preexisting_uid501_file");}
        else{char target[PATH_MAX];snprintf(target,sizeof(target),"%s/private-target",h.fileSystemRepresentation);mkdir(target,0700);chmod(target,0700);symlink("private-target",blocked);lchown(blocked,501,501);}
        lstat(blocked,&before);int fd=publish(h,&listenerIdentity);if(fd>=0)close(fd);BOOL ok=lstat(blocked,&after)==0&&before.st_dev==after.st_dev&&before.st_ino==after.st_ino&&before.st_uid==after.st_uid&&(before.st_mode&07777)==(after.st_mode&07777);
        if(kind<2)ok=ok&&canary(file,&identity);else{char b[64]={0};ssize_t n=readlink(blocked,b,sizeof(b)-1);ok=ok&&n==14&&!memcmp(b,"private-target",14);char target[PATH_MAX];snprintf(target,sizeof(target),"%s/private-target",h.fileSystemRepresentation);struct stat s;ok=ok&&stat(target,&s)==0&&(s.st_mode&0777)==0700;}
        check(fd<0&&ok,kind==0?"preexisting_uid501_directory_unchanged":kind==1?"preexisting_uid501_file_unchanged":"preexisting_uid501_symlink_not_followed_or_modified");
    }
}
static void wholeRename(void){
    NSString *h=newHome("whole-rename");char path[PATH_MAX];strlcpy(path,h.fileSystemRepresentation,sizeof(path));int fd=publish(h,&listenerIdentity);if(fd<0){check(NO,"setup_whole_rename");return;}int p[2];mkpipe(p);pid_t pid=forked();
    if(!pid){close(p[0]);close(listener);Child c={0};if(!mobile()){c.code=77;report(p[1],c);}c.uid=geteuid();int hf=open(path,O_RDONLY|O_DIRECTORY);c.code=renameat(hf,".idh3",hf,"moved-root")||mkdirat(hf,".idh3",0700);c.error=errno;int f=openat(hf,".idh3/canary",O_CREAT|O_EXCL|O_WRONLY,0600);if(f<0)c.code=2;else{write(f,"kept",4);close(f);}close(hf);report(p[1],c);
    }close(p[1]);Child c=join(pid,p[0]);if(c.code==77){skip("real_setuid501_unavailable_whole_rename");close(fd);return;}check(c.code==0&&c.uid==501,"uid501_can_rename_entire_root_directory");BOOL removed=unpublish(fd,&listenerIdentity);struct stat s;BOOL absent=fstatat(fd,"s",&s,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;close(fd);check(removed&&absent,"retained_dirfd_revokes_moved_root_socket");int blocked=publish(h,&listenerIdentity);if(blocked>=0)close(blocked);char file[PATH_MAX];snprintf(file,sizeof(file),"%s/.idh3/canary",path);check(blocked<0&&lstat(file,&s)==0&&s.st_uid==501,"replacement_uid501_directory_not_chmod_or_deleted");
}
static void concurrentCanary(void){
    NSString *h=newHome("concurrent");char path[PATH_MAX],moving[PATH_MAX],file[PATH_MAX];strlcpy(path,h.fileSystemRepresentation,sizeof(path));int original=publish(h,&listenerIdentity);if(original<0){check(NO,"setup_concurrent");return;}
    snprintf(moving,sizeof(moving),"%s/mobile-dir",path);mkdir(moving,0700);chown(moving,501,501);snprintf(file,sizeof(file),"%s/canary",moving);struct stat identity;check(makeCanary(file,&identity),"prepare_concurrent_canary");int held=open(file,O_RDONLY|O_NOFOLLOW);int p[2],go[2];mkpipe(p);mkpipe(go);pid_t pid=forked();
    if(!pid){close(p[0]);close(go[0]);close(listener);Child c={0};char ready='Y';if(!mobile()){c.code=77;ready='N';one(go[1],&ready,YES);report(p[1],c);}c.uid=geteuid();int hf=open(path,O_RDONLY|O_DIRECTORY);one(go[1],&ready,YES);
        for(unsigned i=0;i<600;i++){if(renameat(hf,".idh3",hf,"root-saved")==0){c.moves++;if(renameat(hf,"mobile-dir",hf,".idh3")==0){usleep(300);renameat(hf,".idh3",hf,"mobile-dir");}renameat(hf,"root-saved",hf,".idh3");}usleep(300);}close(hf);close(go[1]);report(p[1],c);
    }close(p[1]);close(go[1]);char ready=0;one(go[0],&ready,NO);close(go[0]);unsigned successes=0;
    for(unsigned i=0;i<600;i++){@autoreleasepool{int fd=publish(h,&listenerIdentity);if(fd>=0){successes++;unpublish(fd,&listenerIdentity);close(fd);}usleep(300);}}
    unpublish(original,&listenerIdentity);close(original);Child c=join(pid,p[0]);struct stat s;BOOL linked=held>=0&&fstat(held,&s)==0&&s.st_nlink==1&&s.st_dev==identity.st_dev&&s.st_ino==identity.st_ino;if(held>=0)close(held);char a[PATH_MAX],b[PATH_MAX];snprintf(a,sizeof(a),"%s/mobile-dir/canary",path);snprintf(b,sizeof(b),"%s/.idh3/canary",path);
    printf("RACE_SAMPLE child_uid=%u real_directory_renames=%u root_publish_attempts=600 success=%u\n",(unsigned)c.uid,c.moves,successes);
    if(c.code==77)skip("real_setuid501_unavailable_concurrency");else if(!c.moves)skip("concurrency_no_real_rename_observed");else check(c.code==0&&linked&&(canary(a,&identity)||canary(b,&identity)),"concurrent_directory_rename_never_loses_uid501_canary");
}
static void creationRace(void){
    NSString *h=newHome("creation-race");char path[PATH_MAX],privatePath[PATH_MAX],secretPath[PATH_MAX];strlcpy(path,h.fileSystemRepresentation,sizeof(path));snprintf(privatePath,sizeof(privatePath),"%s/root-private",path);mkdir(privatePath,0700);chmod(privatePath,0700);snprintf(secretPath,sizeof(secretPath),"%s/private-canary",privatePath);int f=open(secretPath,O_CREAT|O_EXCL|O_WRONLY,0644);const char secret[]="IDH_SYNTHETIC_PRIVATE\n";write(f,secret,sizeof(secret)-1);fchmod(f,0644);close(f);int privateFD=open(privatePath,O_RDONLY|O_DIRECTORY);
    int event[2],ack[2],done[2],p[2];mkpipe(event);mkpipe(ack);mkpipe(done);mkpipe(p);pid_t pid=forked();
    if(!pid){close(event[1]);close(ack[0]);close(done[1]);close(p[0]);close(listener);Child c={0};if(!mobile()){c.code=77;char a='F';one(ack[1],&a,YES);report(p[1],c);}c.uid=geteuid();int hf=open(path,O_RDONLY|O_DIRECTORY);char kind=0;if(one(event[0],&kind,NO)||kind=='N'){c.code=77;report(p[1],c);}
        BOOL moved=kind!='M'||renameat(hf,".idh3",hf,"new-root-away")==0;BOOL swapped=moved&&renameat(hf,"root-private",hf,".idh3")==0;char a=swapped?'A':'F';one(ack[1],&a,YES);char finished=0;one(done[0],&finished,NO);int readable=openat(hf,".idh3/private-canary",O_RDONLY|O_NOFOLLOW);c.moves=swapped?1:0;c.error=errno;c.code=readable>=0?1:((errno==EACCES||errno==EPERM)?0:2);if(readable>=0)close(readable);close(hf);report(p[1],c);
    }close(event[0]);close(ack[1]);close(done[0]);close(p[1]);gateOut=event[1];gateIn=ack[0];armed=1;reached=gateFailed=0;
    int fd=publish(h,&listenerIdentity);if(fd>=0){unpublish(fd,&listenerIdentity);close(fd);}if(!reached){char none='N';one(event[1],&none,YES);}char finished='D';one(done[1],&finished,YES);close(event[1]);close(ack[0]);close(done[1]);Child c=join(pid,p[0]);struct stat s={0};BOOL modeKept=privateFD>=0&&fstat(privateFD,&s)==0&&(s.st_mode&0777)==0700;if(privateFD>=0)close(privateFD);armed=0;
    printf("CREATION_RACE_SAMPLE reached=%d gate_error=%d child_uid=%u swap=%u private_mode=%04o child_read_result=%d\n",reached,gateFailed,(unsigned)c.uid,c.moves,(unsigned)(s.st_mode&0777),c.code);
    if(!reached||c.code==77)skip("creation_race_supported_leaf_not_reached_or_real_setuid_unavailable");else check(!gateFailed&&c.uid==501&&c.moves==1&&c.code==0&&modeKept,"atomic_publication_never_chmods_swapped_root0700_directory");
}
int main(void){@autoreleasepool{
    if(geteuid()!=0){puts("SKIP root_required actual geteuid!=0; no fake uid0 or fixture writes");return 77;}
    signal(SIGPIPE,SIG_IGN);umask(0077);char pattern[]="/private/var/tmp/idh-sbox.XXXXXX";char *fresh=mkdtemp(pattern);if(!fresh){perror("mkdtemp");return 2;}strlcpy(rootPath,fresh,sizeof(rootPath));if(chmod(rootPath,0755)||chdir(rootPath)||mkdir("state",0700)){perror("test root");return 2;}
    printf("ROOT_ONLY_POSIX source=%s testRoot=%s actual_euid=%u\n",IDH_SANDBOX_TRANSPORT_SOURCE,rootPath,(unsigned)geteuid());fflush(stdout);struct sockaddr_un a;if(!addr(IDHSessionSocketPath.fileSystemRepresentation,&a))return 2;listener=socket(AF_UNIX,SOCK_STREAM,0);
    if(listener<0||bind(listener,(void*)&a,sizeof(a))||chmod(IDHSessionSocketPath.fileSystemRepresentation,0666)||listen(listener,8)||lstat(IDHSessionSocketPath.fileSystemRepresentation,&listenerIdentity)){perror("own AF_UNIX listener");return 2;}
    NSString *h=newHome("basic");int dir=publish(h,&listenerIdentity);check(dir>=0,"production_publish");struct stat s;
    if(dir>=0){check(fstat(dir,&s)==0&&s.st_uid==0&&(s.st_mode&0777)==0755,"root_directory_0755_despite_umask0077");connectCase(h,dir);denyMutation(h,dir);check(unpublish(dir,&listenerIdentity),"production_unpublish");close(dir);}
    collisions();wholeRename();concurrentCanary();creationRace();close(listener);listener=-1;
    printf("SUMMARY pass=%u fail=%u skip=%u boundary=UID501_POSIX_ONLY_NOT_APP_SANDBOX\n",passCount,failCount,skipCount);printf("RETAINED_OWNED_FIXTURE_ROOT=%s no recursive cleanup performed\n",rootPath);return failCount?1:(skipCount?77:0);
}}
