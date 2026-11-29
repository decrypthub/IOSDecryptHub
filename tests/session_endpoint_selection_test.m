// Exact current IPC implementation; only HOME and lstat metadata are test seams.
// Does not change or fake peer credentials, execute an App, or prove a sandbox.
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <errno.h>
#include <string.h>
static NSString *home;
static int directoryError, endpointError;
static uid_t directoryUID, endpointUID;
static mode_t directoryMode, endpointMode;
static NSString *fixtureHome(void) { return home; }
static int fixtureLstat(const char *path, struct stat *info) {
    BOOL directory = [@(path) hasSuffix:@"/.idh3"];
    BOOL endpoint = [@(path) hasSuffix:@"/.idh3/s"];
    if (!directory && !endpoint) { errno = ENOENT; return -1; }
    int failure = directory ? directoryError : endpointError;
    if (failure) { errno = failure; return -1; }
    memset(info, 0, sizeof(*info));
    info->st_uid = directory ? directoryUID : endpointUID;
    info->st_mode = directory ? directoryMode : endpointMode;
    return 0;
}
#define NSHomeDirectory fixtureHome
#define lstat fixtureLstat
#ifndef IDH_ENDPOINT_SOURCE
#define IDH_ENDPOINT_SOURCE "../src/session/idh_session_ipc.m"
#endif
#include IDH_ENDPOINT_SOURCE
#undef lstat
#undef NSHomeDirectory
static unsigned passed, failed;
static void check(const char *label, BOOL expectContainer) {
    NSString *actual = IDHSessionClientSocketPath();
    NSString *expected = expectContainer ? [home stringByAppendingPathComponent:@".idh3/s"] : IDHSessionSocketPath;
    BOOL equal = [actual isEqual:expected];
    printf("%s %s selected=%s expected=%s\n", equal?"PASS":"FAIL", label, actual.UTF8String, expected.UTF8String);
    if(equal) passed++; else failed++;
}
static void reset(void) {
    home=@"/var/mobile/Containers/Data/Application/00000000-1111-2222-3333-444444444444";
    directoryError=endpointError=0;
    directoryUID=endpointUID=0;
    directoryMode=S_IFDIR|0755;
    endpointMode=S_IFSOCK|0666;
}
int main(void) { @autoreleasepool {
    puts("METADATA_SEAM actual production selector; not App sandbox, root-peer, or IPC authorization proof");
    reset();check("verified_root_container_alias",YES);
    reset();directoryError=ENOENT;check("missing_container_directory_uses_current_global",NO);
    reset();directoryError=EPERM;check("sandbox_metadata_denial_uses_current_global_attempt",NO);
    reset();endpointError=ENOENT;check("missing_container_socket_uses_current_global",NO);
    reset();directoryUID=501;check("app_owned_directory_not_adopted",NO);
    reset();directoryMode=S_IFLNK|0755;check("directory_symlink_not_followed",NO);
    reset();directoryMode=S_IFDIR|0777;check("writable_root_directory_not_adopted",NO);
    reset();endpointUID=501;check("app_owned_socket_not_adopted",NO);
    reset();endpointMode=S_IFLNK|0777;check("endpoint_symlink_not_followed",NO);
    reset();home=@"/private/var/mobile/Containers/Data/Application/00000000-1111-2222-3333-444444444444";check("private_var_container_alias",YES);
    reset();home=@"/var/mobile";check("manager_noncontainer_uses_current_global",NO);
    reset();home=@"/var/mobile/Containers/Data/Application/not-a-uuid";check("non_uuid_HOME_uses_current_global",NO);
    printf("SUMMARY endpoint_selection pass=%u fail=%u metadata_seams=HOME,lstat\n",passed,failed);
    return failed?1:0;
} }
