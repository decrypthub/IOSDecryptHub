#ifndef IDH_PATHLESS_AUTH_H
#define IDH_PATHLESS_AUTH_H
#include <stdint.h>
#include <stddef.h>
#include <string.h>
/* Input MUST come from a received MACH_RCV_TRAILER_AUDIT, not JSON fields. */
static inline int idh_auth_client_witness(const uint32_t a[8],const char *exe,const char *allowed) {
    return a && a[1]==501 && a[5]>1 && exe && *exe && allowed && *allowed && !strcmp(exe,allowed);
}
static inline int idh_auth_daemon_witness(const uint32_t a[8]) {
    return a && a[1]==0 && a[5]>1;
}
static inline int idh_nonce_equal(const uint64_t a[2],const uint64_t b[2]) {
    return a && b && ((a[0]^b[0])|(a[1]^b[1]))==0;
}
#endif
