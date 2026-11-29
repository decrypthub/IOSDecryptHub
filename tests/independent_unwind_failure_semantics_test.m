// Extend the owned fixture, not production. Each run remains a non-root Mac process.
#define main provided_abi_fixture_main
#include "unwind_proc_info_abi_test.m"
#undef main

static int fail_context(unw_context_t *context){(void)context;return UNW_EBADREG;}
static int fail_initialize(unw_cursor_t *cursor,unw_context_t *context){(void)cursor;(void)context;return UNW_EINVAL;}
static int fail_register(unw_cursor_t *cursor,unw_regnum_t reg,unw_word_t *value){(void)cursor;(void)reg;(void)value;return UNW_EBADREG;}
static int zero_register(unw_cursor_t *cursor,unw_regnum_t reg,unw_word_t *value){(void)cursor;*value=reg==UNW_REG_IP?0:0x8000;return 0;}
static int fixed_register(unw_cursor_t *cursor,unw_regnum_t reg,unw_word_t *value){(void)cursor;*value=reg==UNW_REG_IP?0x1004:0x8000;return 0;}
static int endless_step(unw_cursor_t *cursor){(void)cursor;++stepCalls;++fixtureIndex;return 1;}
static NSMutableDictionary *facts;
static void fact(NSString *name,BOOL ok){facts[name]=@(ok);}
int main(void){@autoreleasepool{
 facts=[NSMutableDictionary new];DHRawStack raw;
 fixture_install(0);captureContext=fail_context;dh_unwind_current(&raw);
 fact(@"capture-error-unchanged",raw.error==UNW_EBADREG && !raw.complete && !raw.count && raw.stopReason==DH_UNWIND_REGISTER_ERROR && !procedureCalls && !stepCalls);
 fixture_install(1);initializeCursor=fail_initialize;dh_unwind_current(&raw);
 fact(@"initialize-error-unchanged",raw.error==UNW_EINVAL && !raw.complete && !raw.count && raw.stopReason==DH_UNWIND_REGISTER_ERROR && !procedureCalls && !stepCalls);
 fixture_install(0);getRegister=fail_register;dh_unwind_current(&raw);
 fact(@"register-error-unchanged",raw.error==UNW_EBADREG && !raw.complete && raw.stopReason==DH_UNWIND_REGISTER_ERROR && !procedureCalls && !stepCalls);
 fixture_install(0);getRegister=zero_register;dh_unwind_current(&raw);
 fact(@"zero-pc-keeps-zero-stop",raw.complete && !raw.error && !raw.count && raw.stopReason==DH_UNWIND_ZERO_PC && !procedureCalls && !stepCalls);
 fixture_install(0);getRegister=fixed_register;stepCursor=endless_step;dh_unwind_current(&raw);
 fact(@"cycle-is-not-complete",!raw.complete && raw.count==1 && raw.error==UNW_EBADFRAME && raw.stopReason==DH_UNWIND_CYCLE && stepCalls==1);
 fixture_install(0);stepCursor=endless_step;dh_unwind_current(&raw);
 fact(@"frame-budget-not-weakened",raw.truncated && !raw.complete && raw.count==DH_STACK_MAX && raw.stopReason==DH_UNWIND_FRAME_LIMIT && stepCalls==DH_STACK_MAX);
 fixture_install(1);procedureError=UNW_ENOINFO;dh_unwind_current(&raw);
 fact(@"procedure-error-does-not-step-or-invent-range",!raw.complete && raw.error==UNW_ENOINFO && raw.stopReason==DH_UNWIND_NO_PROCEDURE && raw.procedureStart==0 && raw.procedureEnd==0 && !stepCalls);
 fixture_install(1);stepError=UNW_EBADFRAME;dh_unwind_current(&raw);
 fact(@"negative-step-status-is-preserved",!raw.complete && raw.error==UNW_EBADFRAME && raw.stepResult==UNW_EBADFRAME && raw.stopReason==DH_UNWIND_STEP_ERROR);
 unsigned failed=0;for(NSNumber *v in facts.allValues)failed+=!v.boolValue;
 NSData *d=[NSJSONSerialization dataWithJSONObject:@{@"facts":facts,@"passed":@(facts.count-failed),@"failed":@(failed),@"boundary":@"Production cursor/error/CFI state machine with controlled libunwind returns; non-arm64e host is not physical PAC proof."} options:NSJSONWritingSortedKeys error:NULL];fwrite(d.bytes,1,d.length,stdout);putchar(10);return failed?1:0;
}}
