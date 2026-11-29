// Standalone owned process: no Agent bootstrap, Hooks, sockets, or file writes.
// Including the production translation unit keeps both range consumers under test.
#include "../src/core/dh_unwind.m"
#include <stddef.h>

__thread int dh_in_hook;
NSString *DHProcessGeneration(void) { return @"owned-unwind-abi-fixture"; }
NSDictionary *DHTargetIdentity(const void *address) { (void)address;return @{}; }

static unsigned fixtureIndex,procedureCalls,stepCalls;
static int signedFields,procedureError,stepError;
static int fixture_context(unw_context_t *context) { memset(context,0,sizeof(*context));return 0; }
static int fixture_initialize(unw_cursor_t *cursor,unw_context_t *context) {
    (void)context;memset(cursor,0,sizeof(*cursor));fixtureIndex=0;return 0;
}
static int fixture_get_reg(unw_cursor_t *cursor,unw_regnum_t reg,unw_word_t *value) {
    (void)cursor;*value=reg==UNW_REG_IP?0x1004+fixtureIndex*0x100:0x8000+fixtureIndex*0x100;return 0;
}
static int fixture_set_reg(unw_cursor_t *cursor,unw_regnum_t reg,unw_word_t value) {
    (void)cursor;(void)reg;(void)value;return 0;
}
__attribute__((noinline)) static int fixture_procedure(unw_cursor_t *cursor,unw_proc_info_t *info) {
    (void)cursor;procedureCalls++;
    if(procedureError)return procedureError;
    memset(info,0,sizeof(*info));
    unw_word_t start=0x1000+fixtureIndex*0x100,end=start+0x80;
    if(signedFields) {
        // The active SDK, not this test, chooses the field signing schema.
        info->start_ip=start;info->end_ip=end;
    } else {
        // Model an older libunwind producer's unsigned object representation.
        memcpy((unsigned char *)info+offsetof(unw_proc_info_t,start_ip),&start,sizeof(start));
        memcpy((unsigned char *)info+offsetof(unw_proc_info_t,end_ip),&end,sizeof(end));
    }
    return 0;
}
static int fixture_step(unw_cursor_t *cursor) {
    (void)cursor;stepCalls++;
    if(stepError)return stepError;
    return fixtureIndex++==0?1:0;
}
static void fixture_install(int signedMode) {
    captureContext=fixture_context;initializeCursor=fixture_initialize;
    getRegister=fixture_get_reg;setRegister=fixture_set_reg;
    getProcedure=fixture_procedure;stepCursor=fixture_step;
    signedFields=signedMode;procedureError=stepError=0;procedureCalls=stepCalls=0;
}
static int fixture_ranges(int signedMode) {
    fixture_install(signedMode);
    uint64_t start=0,end=0;
    if(!dh_unwind_bounds(0x1004,&start,&end) || start!=0x1000 || end!=0x1080)return 10;
    if(dh_unwind_bounds(0x1080,&start,&end))return 11;
    DHRawStack raw;dh_unwind_current(&raw);
    if(raw.count!=2 || raw.pc[0]!=0x1004 || raw.pc[1]!=0x1104 || raw.procedureStart!=0x1100 ||
       raw.procedureEnd!=0x1180 || raw.error || raw.truncated || !raw.complete ||
       raw.stopReason!=DH_UNWIND_METADATA_STOP || stepCalls!=2)return 12;
    printf("PASS %s: bounds=[0x1000,0x1080), two actual fixture steps, last=[0x1100,0x1180), metadata-stop\n",signedMode?"sdk-assigned-fields":"older-unsigned-fields");
    procedureError=UNW_ENOINFO;stepCalls=0;dh_unwind_current(&raw);
    if(raw.complete || raw.truncated || raw.error!=UNW_ENOINFO || raw.stopReason!=DH_UNWIND_NO_PROCEDURE || stepCalls)return 13;
    if(dh_unwind_bounds(0x1004,&start,&end))return 14;
    procedureError=0;stepError=UNW_EBADFRAME;dh_unwind_current(&raw);
    if(raw.complete || raw.truncated || raw.error!=UNW_EBADFRAME || raw.stopReason!=DH_UNWIND_STEP_ERROR || stepCalls!=1)return 15;
    puts("PASS failure semantics: no-procedure and step-error remain incomplete");
    return 0;
}
__attribute__((noinline,optnone)) static void native_chain(unsigned depth,DHRawStack *raw) {
    if(depth)native_chain(depth-1,raw);else dh_unwind_current(raw);
    __asm__ volatile("" ::: "memory");
}
static int fixture_native(void) {
    if(!dh_unwind_available())return 20;
    uint64_t start=0,end=0;
    uint64_t pc=(uint64_t)ptrauth_strip((void *)native_chain,ptrauth_key_function_pointer);
    if(!dh_unwind_bounds(pc,&start,&end) || start>pc || end<=pc)return 21;
    DHRawStack raw;native_chain(3,&raw);unsigned chainFrames=0;
    for(unsigned i=0;i<raw.count;i++)chainFrames+=raw.pc[i]>=start && raw.pc[i]<end;
    printf("NATIVE count=%u chainFrames=%u complete=%d truncated=%d error=%d stop=%s\n",raw.count,chainFrames,raw.complete,raw.truncated,raw.error,dh_unwind_stop_name(raw.stopReason));
    if(chainFrames!=4 || raw.count<5 || raw.error || raw.truncated || !raw.complete)return 22;
    puts("PASS native CFI: four real recursive frames retained through system libunwind");
    return 0;
}
int main(int argc,const char **argv) { @autoreleasepool {
    if(argc!=2) {fputs("usage: unwind_proc_info_abi_test unsigned|signed|native\n",stderr);return 2;}
#if defined(__arm64e__) && __has_feature(ptrauth_qualifier) && defined(_LIBUNWIND_PTRAUTH_RESTRICTED_INTPTR)
    puts("BUILD arm64e; active SDK field qualifiers; PAC runtime required");
#else
    puts("BUILD non-arm64e; no SDK field PAC; not arm64e runtime proof");
#endif
    printf("ABI unw_proc_info_size=%zu start_offset=%zu end_offset=%zu\n",sizeof(unw_proc_info_t),offsetof(unw_proc_info_t,start_ip),offsetof(unw_proc_info_t,end_ip));
    fflush(stdout);
    if(!strcmp(argv[1],"unsigned"))return fixture_ranges(0);
    if(!strcmp(argv[1],"signed"))return fixture_ranges(1);
    if(!strcmp(argv[1],"native"))return fixture_native();
    return 2;
}}
