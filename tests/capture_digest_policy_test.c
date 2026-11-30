#include "../src/core/dh_capture.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
 dh_capture_init();int groups[DH_CAP_SUB_COUNT],digests[DH_DIGEST_COUNT],ops[DH_OPERATION_COUNT];dh_capture_copy_policy_v2(groups,digests,ops);
 for(int i=0;i<DH_DIGEST_COUNT;i++) {assert(dh_capture_digest_enabled(i));unsigned long long epoch=dh_capture_digest_epoch(i);digests[i]=0;assert(dh_capture_apply_policy_v2(groups,digests,ops));assert(!dh_capture_digest_enabled(i));assert(dh_capture_digest_epoch(i)>epoch);digests[i]=1;}
 groups[DH_CAP_DIGEST]=0;digests[DH_DIGEST_MD5]=0;assert(dh_capture_apply_policy_v2(groups,digests,ops));for(int i=0;i<DH_DIGEST_COUNT;i++)assert(!dh_capture_digest_enabled(i));
 groups[DH_CAP_DIGEST]=1;assert(dh_capture_apply_policy_v2(groups,digests,ops));assert(!dh_capture_digest_enabled(DH_DIGEST_MD5));assert(dh_capture_digest_enabled(DH_DIGEST_SHA256));
 puts("PASS digest8 independent gates, parent retention, epochs and full policy application; no local preference files");return 0;
}
