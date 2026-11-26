#include "../src/core/dh_capture.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    assert(argc == 2);
    unlink(argv[1]);
    dh_capture_load(argv[1]);
    assert(DH_CAP_SUB_COUNT == 17);  // Existing persisted indices are a compatibility contract.
    assert(dh_capture_digest_enabled(DH_DIGEST_MD5));
    assert(dh_capture_digest_enabled(DH_DIGEST_SHA256));
    unsigned long long initial = dh_capture_digest_epoch(DH_DIGEST_MD5);
    dh_capture_set_digest(DH_DIGEST_MD5, 0);
    assert(!dh_capture_digest_enabled(DH_DIGEST_MD5));
    assert(dh_capture_digest_enabled(DH_DIGEST_SHA256));
    assert(dh_capture_digest_epoch(DH_DIGEST_MD5) > initial);
    dh_capture_set_sub(DH_CAP_DIGEST, 0);
    assert(!dh_capture_digest_enabled(DH_DIGEST_SHA256));
    assert(dh_capture_digest_configured(DH_DIGEST_SHA256));
    dh_capture_set_sub(DH_CAP_DIGEST, 1);
    assert(!dh_capture_digest_enabled(DH_DIGEST_MD5));
    assert(dh_capture_digest_enabled(DH_DIGEST_SHA256));
    dh_capture_load(argv[1]);
    assert(!dh_capture_digest_enabled(DH_DIGEST_MD5));
    assert(dh_capture_digest_enabled(DH_DIGEST_SHA256));
    assert(!strcmp(dh_capture_digest_name(DH_DIGEST_SHA256), "SHA256"));
    assert(!dh_capture_digest_configured((dh_cap_digest)-1));
    assert(!dh_capture_digest_enabled((dh_cap_digest)DH_DIGEST_COUNT));
    FILE *legacy = fopen(argv[1], "wb"); assert(legacy);
    fputs("v2\nsub DIGEST 0\nsub NETWORK 1\ncat 7 1\n", legacy); fclose(legacy);
    dh_capture_load(argv[1]);
    assert(!dh_capture_digest_enabled(DH_DIGEST_SHA256));
    assert(dh_capture_digest_configured(DH_DIGEST_MD5));
    assert(dh_capture_sub_enabled(DH_CAP_NETWORK));
    assert(dh_capture_cat_paused(7));
    unlink(argv[1]);
    puts("PASS digest leaves, parent restore, epoch, persistence, legacy compatibility");
    return 0;
}
