// Host executables do not link the iOS typed Inline registry. Never report
// this explicit unavailable seam as a real Dobby or device acceptance signal.
#ifndef DH_NETWORK_REAL_ADAPTER
int dh_thunk_install_adapter(uint64_t address,void *replacement,void **original,const char *owner,const char *signature,char *error,size_t size){
    (void)address;(void)replacement;(void)original;(void)owner;(void)signature;
    if(error&&size)snprintf(error,size,"host fixture has no linked typed Inline backend");return -4;
}
#endif
