#ifndef DH_NETWORK_STREAM_STATE_H
#define DH_NETWORK_STREAM_STATE_H
// Record only bytes returned by the real reader. No stream operation occurs here.
#include <stdint.h>
#include <stddef.h>
#include <string.h>

typedef struct {
    uint64_t observed;
    size_t kept;
    unsigned eof : 1;
    unsigned read_error : 1;
    unsigned closed : 1;
    unsigned truncated : 1;
    unsigned counter_overflow : 1;
    unsigned invalid_result : 1;
} DHNetStreamState;

static inline void dh_net_stream_append(DHNetStreamState *s, unsigned char *prefix, size_t capacity,
                                         const void *bytes, int64_t result, size_t requested) {
    if (result < 0) { s->read_error = 1; return; }
    // A zero-length read is not EOF.
    if (!result) { if (requested) s->eof = 1; return; }
    if (!bytes || (uint64_t)result > requested) { s->invalid_result = 1; return; }
    uint64_t n = (uint64_t)result;
    if (UINT64_MAX - s->observed < n) { s->observed = UINT64_MAX; s->counter_overflow = 1; }
    else s->observed += n;
    size_t room = s->kept < capacity ? capacity - s->kept : 0;
    size_t take = n < room ? (size_t)n : room;
    if (take && prefix) { memcpy(prefix + s->kept, bytes, take); s->kept += take; }
    if (n > take) s->truncated = 1;
}
#endif
