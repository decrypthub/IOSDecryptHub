#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ptrauth.h>
#include "fishhook.h"

static int (*original_dladdr)(const void *, Dl_info *);
static unsigned hits, failures;
void dh_health_hook_fail(int board, const char *name) {
    (void)board;failures++;fprintf(stderr,"fishhook write failed: %s\n",name);
}
static void *address(void *p) { return ptrauth_strip(p,ptrauth_key_function_pointer); }
static int replacement_dladdr(const void *p,Dl_info *info) {
    hits++;
    return original_dladdr(p,info); // populated only by production rebind_symbols
}
int main(int argc,char **argv) {
    assert(argc==2);
    Dl_info before={0},after={0},from_image={0};
    const void *pc=address((void *)main);
    assert(dladdr(pc,&before)&&before.dli_fname);
    struct rebinding binding={"dladdr",(void *)replacement_dladdr,(void **)&original_dladdr};
    assert(!rebind_symbols(&binding,1));
    assert(original_dladdr&&address((void *)original_dladdr)!=address((void *)replacement_dladdr));
    unsigned initial=hits;
    assert(dladdr(pc,&after)&&hits>initial&&!strcmp(before.dli_fname,after.dli_fname));
    initial=hits;
    void *image=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(image);
    // The production add-image callback itself resolves the new Mach-O header
    // through the actually rebound dladdr import, matching the crash's route.
    assert(hits>initial);
    int (*lookup)(const void *,Dl_info *)=(int (*)(const void *,Dl_info *))dlsym(image,"owned_lookup");
    assert(lookup);initial=hits;assert(lookup(pc,&from_image)&&hits>initial);
    assert(!strcmp(before.dli_fname,from_image.dli_fname));
    assert(!rebind_symbols(&binding,1));
    assert(address((void *)original_dladdr)!=address((void *)replacement_dladdr));
    memset(&after,0,sizeof(after));assert(original_dladdr(pc,&after)&&!strcmp(before.dli_fname,after.dli_fname));
    assert(dladdr(pc,&after));assert(!dlclose(image));
#if defined(__arm64e__)
    puts("BUILD arm64e: requires real PAC-capable execution; no host emulation");
#else
    puts("BUILD non-arm64e: real Mach-O rebinding, NOT PAC runtime proof");
#endif
    printf("PASS real dladdr import + late owned dlopen callback + DSO import + C original forwarding; hits=%u writeFailures=%u\n",hits,failures);
    assert(!failures);
    return 0;
}
