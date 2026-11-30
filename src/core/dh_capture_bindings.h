#ifndef DH_CAPTURE_BINDINGS_H
#define DH_CAPTURE_BINDINGS_H
#include "fishhook.h"
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
// Private built-in hooks only. Slots must have static Agent lifetime.
// Readiness is NOT import-slot coverage, current IMP ownership, or a hit counter.
int dh_capture_record_original(const char *name, void **original_slot);
int dh_capture_original_ready(const char *name, int *known);
size_t dh_capture_original_count(void);
unsigned long dh_capture_original_overflow(void);
static inline int DHRebindCaptureSymbols(struct rebinding entries[], size_t count) {
    int result=rebind_symbols(entries,count);
    for(size_t i=0;i<count;i++) dh_capture_record_original(entries[i].name,entries[i].replaced);
    return result;
}
#ifdef __cplusplus
}
#endif
#endif
