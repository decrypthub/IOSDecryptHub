#include "dh_dlsym_redirect.h"
#include "dh_capture_bindings.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static int (*original)(int);
static _Atomic unsigned calls;
static int real_one(int x) { atomic_fetch_add(&calls,1);return x+7; }
static int real_two(int x) { return x+19; }
static int wrapper(int x) { assert(original);return original(x); }
static int other_wrapper(int x) { return x-1; }
static void *resolve_worker(void *unused) {
    (void)unused;
    for (unsigned i=0;i<500;i++) {
        int (*f)(int)=dh_dlsym_redirect_lookup("IDH_owned_sample",(void *)real_one);
        assert(f==wrapper && f(3)==10);
    }
    return NULL;
}
int main(void) {
    assert(!dh_dlsym_redirect_lookup(NULL,(void *)real_one));
    assert(!dh_dlsym_redirect_lookup("",(void *)real_one));
    assert(!dh_dlsym_redirect_lookup("unregistered",(void *)real_one));
    struct rebinding entry={"IDH_owned_sample",(void *)wrapper,(void **)&original};
    int known=0;assert(dh_capture_record_original(entry.name,(void **)&original));assert(!dh_capture_original_ready(entry.name,&known)&&known);
    dh_dlsym_register_rebindings(NULL,1);dh_dlsym_register_rebindings(&entry,1);
    assert(!dh_dlsym_redirect_lookup(entry.name,NULL) && !original);
    assert(!dh_dlsym_redirect_lookup(entry.name,(void *)wrapper) && !original);
    void *missing_slot=NULL;
    struct rebinding invalid={"IDH_without_original",(void *)other_wrapper,NULL};
    dh_dlsym_register_rebindings(&invalid,1);
    assert(!dh_dlsym_redirect_lookup(invalid.name,(void *)real_one));
    int (*f)(int)=dh_dlsym_redirect_lookup(entry.name,(void *)real_one);
    assert(dh_capture_original_ready(entry.name,&known)&&known);
    assert(original==real_one && f==wrapper && f(4)==11 && atomic_load(&calls)==1);
    assert(!dh_dlsym_redirect_lookup(entry.name,(void *)real_two) && original==real_one);
    struct rebinding alias={"IDH_other_wrapper",(void *)other_wrapper,(void **)&missing_slot};
    dh_dlsym_register_rebindings(&alias,1);
    assert(!dh_dlsym_redirect_lookup(entry.name,(void *)other_wrapper) && original==real_one);
    pthread_t threads[8];for(unsigned i=0;i<8;i++)assert(!pthread_create(&threads[i],NULL,resolve_worker,NULL));
    for(unsigned i=0;i<8;i++)assert(!pthread_join(threads[i],NULL));
    assert(atomic_load(&calls)==4001);
    printf("PASS dlsym: late original initialized, wrapper result exact, absent/unknown/original-less/recursive/provider mismatch bypass; 4000 concurrent calls exactly once\n");
    return 0;
}
