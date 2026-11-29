// flow domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_vm_map.h"
#import "dh_unwind.h"
#import "dh_event.h"
#import "dh_flow.h"
#import "dh_flow_timers.h"
#import "dh_flow_operations.h"
#import "dh_flow_swift.h"
#import "dh_flow_dispatch.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>


NSDictionary *DHCapabilityFlowExecute(NSString *name, NSDictionary *args) {
    if([name isEqual:@"get_dispatch_entry_state"])return tool_ok(DHDispatchEntryState());
    if([name isEqual:@"run_dispatch_entry_selftest"])return tool_ok(DHDispatchEntrySelfTest());
    if([name isEqual:@"configure_dispatch_entry"]) {
        id value=args[@"enabled"];if(![value isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)value)!=CFBooleanGetTypeID())return tool_err(@"enabled must be boolean");
        NSDictionary *r=DHDispatchEntryConfigure([value boolValue]);return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if([name isEqual:@"get_swift_state"])return tool_ok(DHSwiftState());
    if([name isEqual:@"get_swift_events"]) {
        for(NSString *key in @[@"after_seq",@"limit"])
            if(args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || floor([args[key] doubleValue])!=[args[key] doubleValue]))return tool_err(@"Swift event cursor and limit must be finite integers");
        if((args[@"after_seq"] && ([args[@"after_seq"] doubleValue]<0 || [args[@"after_seq"] doubleValue]>9007199254740991.0)) || (args[@"limit"] && ([args[@"limit"] doubleValue]<1 || [args[@"limit"] doubleValue]>64)))return tool_err(@"Swift event cursor/limit out of range");
        uint64_t task=0;
        if(args[@"swift_task_id"]) {
            id raw=args[@"swift_task_id"];NSString *prefix=[DHProcessGeneration() stringByAppendingString:@":swift:"];
            if(![raw isKindOfClass:NSString.class] || ![raw hasPrefix:prefix] || [raw length]<=prefix.length || [raw length]>prefix.length+3)return tool_err(@"Swift task filter requires a current-generation task ID");
            NSString *number=[raw substringFromIndex:prefix.length];const char *digits=number.UTF8String;
            if(strspn(digits,"0123456789")!=strlen(digits))return tool_err(@"invalid Swift task ID");
            task=strtoull(digits,NULL,10);
            if(!task || task>512 || ![raw isEqual:[prefix stringByAppendingFormat:@"%llu",task]])return tool_err(@"invalid Swift task ID");
        }
        return tool_ok(DHSwiftEvents([args[@"after_seq"] unsignedLongLongValue],args[@"limit"]?[args[@"limit"] unsignedIntValue]:32,task));
    }
    if([name isEqual:@"run_swift_selftest"])return tool_ok(DHSwiftSelfTest());
    if([name isEqual:@"get_swift_tasks"] || [name isEqual:@"configure_swift_capture"]) {
        for(NSString *key in @[@"offset",@"limit",@"max_tasks",@"max_ms"])
            if(args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || floor([args[key] doubleValue])!=[args[key] doubleValue]))return tool_err(@"Swift page and budgets must be finite integers");
        if([name isEqual:@"get_swift_tasks"]) {
            if((args[@"offset"] && ([args[@"offset"] doubleValue]<0 || [args[@"offset"] doubleValue]>512)) || (args[@"limit"] && ([args[@"limit"] doubleValue]<1 || [args[@"limit"] doubleValue]>16)))return tool_err(@"Swift offset 0..512; limit 1..16");
            return tool_ok(DHSwiftRead([args[@"offset"] unsignedIntValue],args[@"limit"]?[args[@"limit"] unsignedIntValue]:16));
        }
        id on=args[@"enabled"];
        if(!on || CFGetTypeID((__bridge CFTypeRef)on)!=CFBooleanGetTypeID())return tool_err(@"Swift enabled must be a boolean");
        if((args[@"max_tasks"] && ([args[@"max_tasks"] doubleValue]<1 || [args[@"max_tasks"] doubleValue]>128)) || (args[@"max_ms"] && ([args[@"max_ms"] doubleValue]<1 || [args[@"max_ms"] doubleValue]>60000)))return tool_err(@"Swift budgets out of range");
        NSDictionary *result=DHSwiftConfigure([on boolValue],args[@"max_tasks"]?[args[@"max_tasks"] unsignedIntValue]:128,args[@"max_ms"]?[args[@"max_ms"] unsignedIntValue]:30000);
        return [result[@"ok"] boolValue]?tool_ok(result):tool_err(result[@"reason"]?:@"Swift capture preparation failed");
    }
    if([name isEqual:@"get_operation_state"])return tool_ok(DHFlowOperationState());
    if([name isEqual:@"run_operation_selftest"])return tool_ok(DHFlowOperationSelfTest());
    if([name isEqual:@"get_unwind_state"])return tool_ok(DHUnwindRecipeState());
    if([name isEqual:@"run_unwind_selftest"])return tool_ok(DHUnwindRecipeSelfTest());
    if([name isEqual:@"set_unwind_recipe_enabled"]) {
        id slot=args[@"recipe_slot"],on=args[@"enabled"];
        if(![slot isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)slot)==CFBooleanGetTypeID() || !isfinite([slot doubleValue]) || floor([slot doubleValue])!=[slot doubleValue] || [slot doubleValue]<1 || [slot doubleValue]>32 || !on || CFGetTypeID((__bridge CFTypeRef)on)!=CFBooleanGetTypeID())return tool_err(@"recipe_slot must be an integer 1..32 and enabled a boolean");
        NSDictionary *r=DHUnwindSetRecipeEnabled([slot unsignedIntValue],[on boolValue]);return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if([name isEqual:@"register_unwind_recipe"]) {
        id raw=args[@"address"];
        if(![raw isKindOfClass:NSString.class] || [raw length]<3 || [raw length]>18 || !([raw hasPrefix:@"0x"] || [raw hasPrefix:@"0X"]))return tool_err(@"address requires strict 0x hex");
        const char *text=[raw UTF8String];if(!text || strlen(text)!=[raw lengthOfBytesUsingEncoding:NSUTF8StringEncoding] || strspn(text+2,"0123456789abcdefABCDEF")!=strlen(text+2))return tool_err(@"invalid hex address");
        uint64_t address=strtoull(text+2,NULL,16);if(!address || address%4 || !dh_vm_address_executable(address))return tool_err(@"address must be a current aligned executable instruction");
        AnalysisAddressInfo info={0};
        if(analysis_address_info(address,&info) || !info.has_function || strcmp(info.confidence,"high") || info.function_end<=info.function_start || info.function_end-info.function_start>1024)return tool_err(@"recipe requires independent bounded LC_FUNCTION_STARTS function metadata");
        NSDictionary *r=DHUnwindRegisterRecipe(info.function_start,info.function_end,@"lc_function_starts");return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
    }
    if([name isEqual:@"get_flow_state"])return tool_ok(DHFlowState());
    if([name isEqual:@"get_timer_state"])return tool_ok(DHFlowTimerRecords());
    if([name isEqual:@"run_flow_selftest"])return tool_ok(DHFlowSelfTest());
    if([name isEqual:@"configure_async_capture"] || [name isEqual:@"get_async_tasks"] || [name isEqual:@"get_flow_diagnostics"] || [name isEqual:@"get_async_registrations"]) {
        for(NSString *key in @[@"enabled",@"capture_roots"])if(args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])!=CFBooleanGetTypeID()))return tool_err(@"flow switches must be booleans");
        for(NSString *key in @[@"offset",@"limit",@"max_tasks",@"max_ms"])if(args[key] && (![args[key] isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)args[key])==CFBooleanGetTypeID() || !isfinite([args[key] doubleValue]) || [args[key] doubleValue]!=floor([args[key] doubleValue]) || [args[key] doubleValue]<0 || [args[key] doubleValue]>60000))return tool_err(@"flow bounds must be finite nonnegative integers");
        if([name isEqual:@"get_flow_diagnostics"]) {
            unsigned offset=[args[@"offset"] unsignedIntValue],limit=args[@"limit"]?[args[@"limit"] unsignedIntValue]:1;
            if(offset>16 || !limit || limit>4)return tool_err(@"diagnostic page out of range");
            return tool_ok(DHFlowDiagnostics(offset,limit));
        }
        if([name isEqual:@"get_async_registrations"]) {
            unsigned offset=[args[@"offset"] unsignedIntValue],limit=args[@"limit"]?[args[@"limit"] unsignedIntValue]:4;
            if(offset>128 || !limit || limit>8)return tool_err(@"registration page out of range");
            return tool_ok(DHFlowRegistrations(offset,limit));
        }
        if([name isEqual:@"configure_async_capture"]) {
            if(!args[@"enabled"])return tool_err(@"enabled is required");
            unsigned budget=args[@"max_tasks"]?[args[@"max_tasks"] unsignedIntValue]:128,ms=args[@"max_ms"]?[args[@"max_ms"] unsignedIntValue]:30000;
            if(!budget || budget>256 || !ms || ms>60000)return tool_err(@"async window out of range");
            NSDictionary *r=DHFlowConfigureWithCallbacks([args[@"enabled"] boolValue],[args[@"capture_roots"] boolValue],budget,ms,args[@"queue_exclude"],args[@"root_queue_include"],args[@"root_api_include"],args[@"root_callback_include"]);return [r[@"ok"] boolValue]?tool_ok(r):tool_err(r[@"error"]);
        }
        unsigned offset=[args[@"offset"] unsignedIntValue],limit=args[@"limit"]?[args[@"limit"] unsignedIntValue]:32;uint64_t task=0;
        if(offset>1024 || !limit || limit>128)return tool_err(@"async page out of range");
        if(args[@"task_id"]) {
            NSString *prefix=[DHProcessGeneration() stringByAppendingString:@":async:"];id value=args[@"task_id"];
            if(![value isKindOfClass:NSString.class] || ![value hasPrefix:prefix])return tool_err(@"unknown task generation");
            const char *number=[[value substringFromIndex:prefix.length] UTF8String];char *end=NULL;task=strtoull(number,&end,10);
            if(!number[0] || *end || task<1 || task>1024)return tool_err(@"invalid task id");
        }
        return tool_ok(DHFlowRead(offset,limit,task));
    }
    return nil;
}
