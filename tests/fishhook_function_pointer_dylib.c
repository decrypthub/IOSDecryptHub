#include <dlfcn.h>
int owned_lookup(const void *p,Dl_info *info) { return dladdr(p,info); }
