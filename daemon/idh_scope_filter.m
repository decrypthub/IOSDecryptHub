#import "idh_scope_filter.h"
#import "../src/dh_shared.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <limits.h>

NSString *const IDHScopeDisabledBundleSentinel=@"::IDH_DISABLED_NO_SCOPED_APP::";
static NSString *const SFName=@"IOSDecryptHubLoader.plist",*const SFJournal=@"scope-filter.pending.plist";
static BOOL SFBundle(id b){
    if(![b isKindOfClass:NSString.class]||![b length]||[b length]>255||[b hasPrefix:@"com.apple."])return NO;
    NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_"] invertedSet];
    return [b rangeOfCharacterFromSet:bad].location==NSNotFound;
}
NSData *IDHScopeFilterData(NSArray *scope,NSError **error){
    if(![scope isKindOfClass:NSArray.class]||scope.count>1024){if(error)*error=[NSError errorWithDomain:@"IDHScopeFilter" code:EINVAL userInfo:nil];return nil;}
    NSMutableArray *ids=[NSMutableArray array];for(id b in scope){if(!SFBundle(b)){if(error)*error=[NSError errorWithDomain:@"IDHScopeFilter" code:EINVAL userInfo:nil];return nil;}if(![ids containsObject:b])[ids addObject:b];}
    return [NSPropertyListSerialization dataWithPropertyList:@{@"Filter":@{@"Bundles":ids.count?ids:@[IDHScopeDisabledBundleSentinel]}} format:NSPropertyListXMLFormat_v1_0 options:0 error:error];
}
static void SFError(NSString *phase) __attribute__((noreturn));
static void SFError(NSString *phase){@throw [NSException exceptionWithName:@"IDHScopeFilterIO" reason:phase userInfo:@{@"errno":@(errno?:EIO)}];}
static NSString *SFReal(NSString *path){char real[PATH_MAX];return path.length&&realpath(path.fileSystemRepresentation,real)?[NSString stringWithUTF8String:real]:nil;}
static int SFRootDirectory(NSString *path){
    int fd=open(path.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat st;
    if(fd<0)return -1;
    if(fstat(fd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=0||(st.st_mode&022)){close(fd);errno=EPERM;return -1;}return fd;
}
static NSDictionary *SFRead(int directory,NSString *name,BOOL ownRootFile){
    int fd=openat(directory,name.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0){if(errno==ENOENT)return @{@"exists":@NO};SFError(@"read_final_node_no_follow");}
    struct stat st;
    // No new owner/mode restrictions on the existing authoritative scope pref.
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<0||st.st_size>8*1024*1024||(ownRootFile&&(st.st_uid!=0||st.st_nlink!=1||(st.st_mode&022)||([name isEqual:SFJournal]&&(st.st_mode&077))))){close(fd);errno=EPERM;SFError(@"invalid_file_metadata");}
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)st.st_size];size_t done=0;
    while(done<data.length){ssize_t n=read(fd,(uint8_t *)data.mutableBytes+done,data.length-done);if(n<0&&errno==EINTR)continue;if(n<=0){close(fd);errno=EIO;SFError(@"read_bytes");}done+=(size_t)n;}
    struct stat after;char extra;
    BOOL same=fstat(fd,&after)==0&&st.st_size==after.st_size&&st.st_mtimespec.tv_sec==after.st_mtimespec.tv_sec&&st.st_mtimespec.tv_nsec==after.st_mtimespec.tv_nsec&&read(fd,&extra,1)==0;
    close(fd);if(!same){errno=EBUSY;SFError(@"file_changed_during_read");}
    return @{@"exists":@YES,@"data":data,@"uid":@(st.st_uid),@"gid":@(st.st_gid),@"mode":@(st.st_mode&0777)};
}
static NSDictionary *SFData(NSDictionary *old,NSData *data,BOOL filter){
    if([old[@"exists"] boolValue]){NSMutableDictionary *v=[old mutableCopy];v[@"data"]=data;return v;}
    return @{@"exists":@YES,@"data":data,@"uid":@0,@"gid":@0,@"mode":@(filter?0644:0600)};
}
static void SFWrite(int directory,NSString *name,NSDictionary *value,BOOL ownRootFile){
    if(![value[@"exists"] boolValue]){if(unlinkat(directory,name.fileSystemRepresentation,0)&&errno!=ENOENT)SFError(@"unlink");if(fsync(directory))SFError(@"fsync_unlink_directory");return;}
    NSString *temp=[@".idh-scope-" stringByAppendingString:NSUUID.UUID.UUIDString];
    int fd=openat(directory,temp.fileSystemRepresentation,O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_WRONLY,0600);if(fd<0)SFError(@"create_temp");BOOL renamed=NO;
    @try{
        NSData *data=value[@"data"];if(![data isKindOfClass:NSData.class]||data.length>8*1024*1024){errno=EINVAL;SFError(@"invalid_snapshot");}
        size_t done=0;while(done<data.length){ssize_t n=write(fd,(const uint8_t *)data.bytes+done,data.length-done);if(n<0&&errno==EINTR)continue;if(n<=0)SFError(@"write_temp");done+=(size_t)n;}
        if(fchown(fd,[value[@"uid"] unsignedIntValue],[value[@"gid"] unsignedIntValue])||fchmod(fd,[value[@"mode"] unsignedIntValue])||fsync(fd))SFError(@"temp_metadata_or_fsync");
        struct stat a,b;if(fstat(fd,&a)||fstatat(directory,temp.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW)||a.st_ino!=b.st_ino||a.st_dev!=b.st_dev||!S_ISREG(b.st_mode)){errno=EBUSY;SFError(@"temp_replaced");}
        if(renameat(directory,temp.fileSystemRepresentation,directory,name.fileSystemRepresentation))SFError(@"rename");renamed=YES;
        if(fsync(directory))SFError(@"fsync_rename_directory");
        if(![SFRead(directory,name,ownRootFile) isEqual:value]){errno=EBUSY;SFError(@"published_bytes_changed");}
    }@finally{int saved=errno;close(fd);if(!renamed)unlinkat(directory,temp.fileSystemRepresentation,0);errno=saved;}
}
static NSDictionary *SFPlist(NSDictionary *snapshot){
    if(![snapshot[@"exists"] boolValue])return @{};
    id p=[NSPropertyListSerialization propertyListWithData:snapshot[@"data"] options:NSPropertyListImmutable format:NULL error:NULL];
    if(![p isKindOfClass:NSDictionary.class]){errno=EINVAL;SFError(@"invalid_plist_preserved");}return p;
}
static BOOL SFAllowed(NSDictionary *actual,NSArray *allowed){for(id v in allowed)if([actual isEqual:v])return YES;return NO;}
static void SFRestore(int p,NSString *name,int f,NSDictionary *j){
    if(!SFAllowed(SFRead(p,name,NO),@[j[@"oldPrefs"],j[@"newPrefs"]])||!SFAllowed(SFRead(f,SFName,YES),@[j[@"oldFilter"],j[@"newFilter"],j[@"sentinel"]])){errno=EBUSY;SFError(@"recovery_conflict_external_bytes_preserved");}
    SFWrite(p,name,j[@"oldPrefs"],NO);SFWrite(f,SFName,j[@"oldFilter"],YES);
}
static NSDictionary *SFTransaction(NSString *prefPath,NSString *bootstrap,NSString *statePath,NSArray *add,NSArray *remove,BOOL change){
    int p=-1,f=-1,s=-1,lock=-1;NSDictionary *journal=nil;BOOL journalWritten=NO;
    @try{
        if(geteuid()!=0||!prefPath.length||!bootstrap.length||!statePath.length){errno=EPERM;SFError(@"invalid_context");}
        // Accept the installed system aliases. Only the resolved, pinned root Filter/state
        // directories are protected here; no new all-parent owner/mode policy is imposed.
        NSString *root=SFReal(bootstrap),*filter=SFReal([bootstrap stringByAppendingPathComponent:@"Library/MobileSubstrate/DynamicLibraries"]);
        NSString *actual=[root stringByAppendingPathComponent:@"usr/lib/TweakInject"],*physical=[root stringByAppendingPathComponent:@"Library/MobileSubstrate/DynamicLibraries"];
        if(!root||!filter||!([filter isEqual:actual]||[filter isEqual:physical])){errno=EPERM;SFError(@"unexpected_filter_alias_target");}
        f=SFRootDirectory(filter);s=SFRootDirectory(statePath);
        p=open(prefPath.stringByDeletingLastPathComponent.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(p<0||f<0||s<0)SFError(@"open_directories");
        lock=openat(s,"scope-filter.lock",O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);struct stat st;
        if(lock<0||fstat(lock,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)||flock(lock,LOCK_EX|LOCK_NB))SFError(@"transaction_lock");
        NSDictionary *pending=SFRead(s,SFJournal,YES);
        if([pending[@"exists"] boolValue]){
            NSDictionary *old=SFPlist(pending);
            if(![old[@"schema"] isEqual:@1]||![old[@"prefsPath"] isEqual:prefPath]||![old[@"filterPath"] isEqual:filter]){errno=EINVAL;SFError(@"pending_binding");}
            SFRestore(p,prefPath.lastPathComponent,f,old);SFWrite(s,SFJournal,@{@"exists":@NO},YES);
        }
        NSDictionary *oldPrefs=SFRead(p,prefPath.lastPathComponent,NO),*oldFilter=SFRead(f,SFName,YES);
        NSMutableDictionary *prefs=[SFPlist(oldPrefs) mutableCopy];id array=prefs[DH_KEY_BUNDLES];
        if(array&&![array isKindOfClass:NSArray.class]){errno=EINVAL;SFError(@"invalid_scope_array_preserved");}
        NSMutableArray *scope=[(array?:@[]) mutableCopy];
        if(change){
            if(![add isKindOfClass:NSArray.class]||![remove isKindOfClass:NSArray.class]){errno=EINVAL;SFError(@"invalid_scope_arguments");}
            for(id b in remove){if(![b isKindOfClass:NSString.class]){errno=EINVAL;SFError(@"invalid_remove");}[scope removeObject:b];}
            for(id b in add){if(!SFBundle(b)){errno=EINVAL;SFError(@"invalid_bundle_id");}if(![scope containsObject:b])[scope addObject:b];}
        }
        NSError *error=nil;NSData *fd=IDHScopeFilterData(scope,&error);if(!fd){errno=EINVAL;SFError(@"invalid_existing_or_requested_scope");}
        NSDictionary *newPrefs=oldPrefs;
        if(change){prefs[DH_KEY_BUNDLES]=scope;NSData *pd=[NSPropertyListSerialization dataWithPropertyList:prefs format:NSPropertyListXMLFormat_v1_0 options:0 error:&error];if(!pd){errno=EINVAL;SFError(@"serialize_prefs");}newPrefs=SFData(oldPrefs,pd,NO);}
        NSDictionary *newFilter=SFData(oldFilter,fd,YES),*sentinel=SFData(oldFilter,IDHScopeFilterData(@[],NULL),YES);
        if([oldPrefs isEqual:newPrefs]&&[oldFilter isEqual:newFilter])return @{@"ok":@YES,@"scope":scope,@"injectionProjection":@"current",@"coldRelaunchRequired":@YES};
        journal=@{@"schema":@1,@"prefsPath":prefPath,@"filterPath":filter,@"oldPrefs":oldPrefs,@"newPrefs":newPrefs,@"oldFilter":oldFilter,@"newFilter":newFilter,@"sentinel":sentinel};
        NSData *jd=[NSPropertyListSerialization dataWithPropertyList:journal format:NSPropertyListBinaryFormat_v1_0 options:0 error:&error];if(!jd){errno=EINVAL;SFError(@"serialize_journal");}
        SFWrite(s,SFJournal,SFData(@{@"exists":@NO},jd,NO),YES);journalWritten=YES;
        if(![SFRead(p,prefPath.lastPathComponent,NO) isEqual:oldPrefs]||![SFRead(f,SFName,YES) isEqual:oldFilter]){errno=EBUSY;SFError(@"external_change_before_commit");}
        SFWrite(f,SFName,sentinel,YES); // fail-closed transient; no widening of the scope gate
        if(![oldPrefs isEqual:newPrefs]) SFWrite(p,prefPath.lastPathComponent,newPrefs,NO);
        SFWrite(f,SFName,newFilter,YES);
        SFWrite(s,SFJournal,@{@"exists":@NO},YES);journalWritten=NO;
        return @{@"ok":@YES,@"scope":scope,@"injectionProjection":@"published",@"coldRelaunchRequired":@YES};
    }@catch(NSException *e){
        NSString *rollback=@"not_started";BOOL restored=NO;
        if(journalWritten&&journal){@try{SFRestore(p,prefPath.lastPathComponent,f,journal);SFWrite(s,SFJournal,@{@"exists":@NO},YES);restored=YES;rollback=@"restored";}@catch(NSException *r){rollback=r.reason?:@"pending";}}
        return @{@"ok":@NO,@"error":@"injection_projection_error",@"phase":e.reason?:@"internal",@"errno":e.userInfo[@"errno"]?:@(EIO),@"rollback":rollback,@"rollbackRestored":@(restored),@"injectionProjection":@"error",@"authorizationSource":@"prefs_only"};
    }@finally{if(lock>=0){flock(lock,LOCK_UN);close(lock);}if(p>=0)close(p);if(f>=0)close(f);if(s>=0)close(s);}
}
NSDictionary *IDHScopeFilterUpdate(NSString *p,NSString *r,NSString *s,NSArray *a,NSArray *d){return SFTransaction(p,r,s,a,d,YES);}
NSDictionary *IDHScopeFilterReconcile(NSString *p,NSString *r,NSString *s){return SFTransaction(p,r,s,nil,nil,NO);}
