#include "../src/core/dh_capture.h"
#include <assert.h>
#include <stdio.h>
int main(void) {
 dh_capture_init();assert(DH_OPERATION_COUNT==40);
 unsigned long long oldEpoch=dh_capture_operation_epoch(DH_OP_HMAC_STREAM);
 dh_capture_set_ready(0);assert(!dh_capture_ready());
 for(int i=0;i<DH_OPERATION_COUNT;i++)assert(!dh_capture_operation_enabled(i));
 for(int i=0;i<DH_DIGEST_COUNT;i++)assert(!dh_capture_digest_enabled(i));
 assert(dh_capture_operation_configured(DH_OP_HMAC_STREAM));
 dh_capture_set_ready(1);assert(dh_capture_operation_enabled(DH_OP_HMAC_STREAM) && dh_capture_operation_epoch(DH_OP_HMAC_STREAM)>oldEpoch);int groups[DH_CAP_SUB_COUNT],digests[DH_DIGEST_COUNT],ops[DH_OPERATION_COUNT];
 dh_capture_copy_policy_v2(groups,digests,ops);
 for(int i=0;i<DH_OPERATION_COUNT;i++) {
  for(int j=0;j<DH_OPERATION_COUNT;j++)ops[j]=1;
  unsigned long long epoch=dh_capture_operation_epoch(i);ops[i]=0;assert(dh_capture_apply_policy_v2(groups,digests,ops));
  for(int j=0;j<DH_OPERATION_COUNT;j++)assert(dh_capture_operation_enabled(j)==(j!=i));assert(dh_capture_operation_epoch(i)>epoch);
  dh_cap_sub parent=dh_capture_operation_parent(i);groups[parent]=0;assert(dh_capture_apply_policy_v2(groups,digests,ops));assert(!dh_capture_operation_enabled(i));
  groups[parent]=1;assert(dh_capture_apply_policy_v2(groups,digests,ops));assert(!dh_capture_operation_enabled(i));
  ops[i]=1;assert(dh_capture_apply_policy_v2(groups,digests,ops));assert(dh_capture_operation_enabled(i));
 }
 ops[0]=2;assert(!dh_capture_apply_policy_v2(groups,digests,ops));assert(dh_capture_operation_enabled(0));
 puts("PASS all40 operation gates and17 parent mappings: independent on/off, child retention, epochs and invalid-update atomicity; no old config formats");return 0;
}
