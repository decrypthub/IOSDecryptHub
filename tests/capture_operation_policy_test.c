#include "../src/core/dh_capture.h"
#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
static atomic_int done, errors;
static void *writer(void *unused) {
    (void)unused; int g[DH_CAP_SUB_COUNT],d[DH_DIGEST_COUNT],o[DH_OPERATION_COUNT];
    dh_capture_copy_policy_v2(g,d,o);
    for (int i=0;i<10000;i++) { g[DH_CAP_NETWORK]=i&1; (void)dh_capture_apply_policy_v2(g,d,o); }
    atomic_store(&done,1);return NULL;
}
static void *reader(void *unused) {
    (void)unused; unsigned long long epoch=dh_capture_operation_epoch(DH_OP_HMAC_STREAM);
    while(!atomic_load(&done)) if(!dh_capture_operation_enabled(DH_OP_HMAC_STREAM)||epoch!=dh_capture_operation_epoch(DH_OP_HMAC_STREAM)) atomic_fetch_add(&errors,1);
    return NULL;
}
int main(int argc,char **argv) {
    assert(argc==2);unlink(argv[1]);dh_capture_load(argv[1]);assert(DH_CAP_SUB_COUNT==17&&DH_DIGEST_COUNT==8&&DH_OPERATION_COUNT==4);
    assert(!strcmp(dh_capture_operation_name(DH_OP_HMAC_STREAM),"HMAC_STREAM"));
    assert(dh_capture_operation_parent(DH_OP_HMAC_STREAM)==DH_CAP_HMAC);
    assert(dh_capture_operation_parent(DH_OP_SYMMETRIC_STREAM)==DH_CAP_SYMMETRIC);
    unsigned long long e=dh_capture_operation_epoch(DH_OP_HMAC_STREAM);
    dh_capture_set_operation(DH_OP_HMAC_ONESHOT,0);assert(!dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT));assert(dh_capture_operation_enabled(DH_OP_HMAC_STREAM));
    assert(dh_capture_operation_epoch(DH_OP_HMAC_STREAM)==e);
    dh_capture_set_sub(DH_CAP_HMAC,0);assert(!dh_capture_operation_enabled(DH_OP_HMAC_STREAM));assert(dh_capture_operation_configured(DH_OP_HMAC_STREAM));
    dh_capture_set_sub(DH_CAP_HMAC,1);assert(!dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT));assert(dh_capture_operation_enabled(DH_OP_HMAC_STREAM));
    assert(dh_capture_operation_epoch(DH_OP_HMAC_STREAM)>e);
    int g[DH_CAP_SUB_COUNT],d[DH_DIGEST_COUNT],o[DH_OPERATION_COUNT];dh_capture_copy_policy_v2(g,d,o);
    (void)dh_capture_apply_policy(g,d);assert(!dh_capture_operation_configured(DH_OP_HMAC_ONESHOT));
    dh_capture_load(argv[1]);assert(!dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT));assert(dh_capture_operation_enabled(DH_OP_HMAC_STREAM));
    dh_capture_copy_policy_v2(g,d,o);e=dh_capture_operation_epoch(DH_OP_HMAC_STREAM);o[0]=2;
    assert(!dh_capture_apply_policy_v2(g,d,o));assert(!dh_capture_operation_configured(DH_OP_HMAC_ONESHOT));assert(dh_capture_operation_epoch(DH_OP_HMAC_STREAM)==e);
    assert(!dh_capture_operation_enabled((dh_cap_operation)-1));assert(!dh_capture_operation_enabled((dh_cap_operation)DH_OPERATION_COUNT));
    assert(dh_capture_operation_parent((dh_cap_operation)-1)==DH_CAP_SUB_COUNT);
    FILE *f=fopen(argv[1],"wb");assert(f);fputs("v2\nsub HMAC 0\ndigest MD5 0\n",f);fclose(f);dh_capture_load(argv[1]);
    assert(dh_capture_operation_configured(DH_OP_HMAC_ONESHOT));assert(!dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT));assert(!dh_capture_digest_enabled(DH_DIGEST_MD5));
    unlink(argv[1]);dh_capture_load("/dev/null/idh-observer-fixture.conf");
    pthread_t a,b;assert(!pthread_create(&a,NULL,reader,NULL));assert(!pthread_create(&b,NULL,writer,NULL));pthread_join(b,NULL);pthread_join(a,NULL);assert(!atomic_load(&errors));
    dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_BUDGET);assert(dh_capture_skipped_count(DH_OP_HMAC_STREAM,DH_SKIP_BUDGET)==1);
    puts("PASS operation4 independence, parent retention, epochs, named persistence, legacy preservation, invalid atomicity and 10000 unrelated concurrent writes");return 0;
}
