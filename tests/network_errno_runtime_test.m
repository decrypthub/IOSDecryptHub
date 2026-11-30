// Own host process only; calls actual production wrappers with stub originals.
// No install_* function, socket(), connect(), URL task, Wi-Fi flag or permission API runs.
#define main idh_existing_network_fixture_not_called
#include "network_capture_runtime_test.m"
#undef main
static unsigned probe_calls;
static int probe_errno;
static int fake_connect(int fd,const struct sockaddr *address,socklen_t length){
    (void)fd;(void)address;(void)length;probe_calls++;errno=probe_errno;return -1;
}
static int fake_resolve(const char *node,const char *service,const struct addrinfo *hints,struct addrinfo **out){
    (void)node;(void)service;(void)hints;(void)out;probe_calls++;errno=ENETDOWN;return EAI_SYSTEM;
}
static void observer_changes_errno(id receiver,SEL command,DHLogEntry *entry){
    (void)receiver;(void)command;(void)entry;errno=EBADF;
}
int main(void){@autoreleasepool{
    events=[NSMutableArray new];dh_capture_init();
    // The mock log sink is allowed to change errno; production must preserve
    // errno from the underlying failing POSIX call, including EINPROGRESS.
    Method append=class_getInstanceMethod(DHLogStore.class,@selector(append:));
    IMP pristine=method_setImplementation(append,(IMP)observer_changes_errno);
    orig_dh_connect=fake_connect;orig_dh_getaddrinfo=fake_resolve;
    struct sockaddr_in address={0};address.sin_family=AF_INET;address.sin_addr.s_addr=htonl(0xc0000201);address.sin_port=htons(1);
    unsigned failures=0;
    int inputs[2]={ENETDOWN,EINPROGRESS};
    for(unsigned i=0;i<2;i++){
        probe_calls=0;probe_errno=inputs[i];errno=0;
        int result=hooked_dh_connect(37,(const struct sockaddr *)&address,sizeof(address));int actual=errno;
        int okay=result==-1&&actual==inputs[i]&&probe_calls==1;
        printf("%s connect result=%d errno=%d expectedErrno=%d originalCalls=%u\n",okay?"PASS":"FAIL",result,actual,inputs[i],probe_calls);failures+=!okay;
    }
    probe_calls=0;errno=0;struct addrinfo *out=NULL;
    int result=hooked_dh_getaddrinfo("offline-owned-stub.invalid","1",NULL,&out);int actual=errno;
    int okay=result==EAI_SYSTEM&&actual==ENETDOWN&&probe_calls==1;
    printf("%s getaddrinfo result=%d errno=%d expectedErrno=%d originalCalls=%u\n",okay?"PASS":"FAIL",result,actual,ENETDOWN,probe_calls);failures+=!okay;
    method_setImplementation(append,pristine);
    printf("ZERO_NETWORK_WRAPPER_CONTRACT failures=%u; NOT wifiDenied causal proof or LAN acceptance\n",failures);
    return failures?1:0;
}}
