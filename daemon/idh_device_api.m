#import "idh_device_api.h"

static NSArray *device_definitions(void) {
    return @[
        @{@"name":@"generate_device_profile",@"description":@"Generate six device-profile draft fields without enabling, saving or applying any setting.",@"inputSchema":@{@"type":@"object",@"additionalProperties":@NO,@"properties":@{}}},
        @{@"name":@"get_app_settings",@"description":@"Read complete schema2 App settings, revision, active process generations, actual acknowledgements and Hook methods.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"bundleId"],@"additionalProperties":@NO,@"properties":@{@"bundleId":@{@"type":@"string"}}}},
        @{@"name":@"set_app_settings",@"description":@"Atomically save one complete schema2 settings document using revision and the exact observed process-generation set. Does not restart Apps. No old-schema conversion.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"bundleId",@"revision",@"settings",@"processGenerations"],@"additionalProperties":@NO,
            @"properties":@{@"bundleId":@{@"type":@"string"},@"revision":@{@"type":@"string"},@"settings":@{@"type":@"object"},
                @"processGenerations":@{@"type":@"array",@"maxItems":@32,@"uniqueItems":@YES,@"items":@{@"type":@"string"}}}}},

        @{@"name": @"list_installed_apps", @"description": @"List installed apps (with version/build), current injection scope, and per-app stored event summaries. Optional user_only or bundle filter.",
          @"inputSchema": @{@"type": @"object", @"properties": @{
              @"user_only": @{@"type": @"boolean", @"description": @"When true, return only user-installed apps (kind == user)"},
              @"bundle": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter on bundleId or app name"},
          }}},
        @{@"name": @"read_app_events", @"description": @"Read an app's stored events. Omit after/before to read the latest slice; pass before=oldestSeq to page older events, or after=latestSeq to poll newer events. Set seq_field='agent' to filter after/before against in-process agentSeq instead of archive seq.",
          @"inputSchema": @{@"type": @"object", @"required": @[@"bundle_id"], @"properties": @{
              @"bundle_id": @{@"type": @"string", @"description": @"App bundle identifier"},
              @"categories": @{@"type": @"array", @"items": @{@"type": @"integer", @"minimum": @0, @"maximum": @8},
                               @"description": @"Optional category IDs: 0=digest, 1=hmac, 2=sym, 3=asym, 4=file, 5=sys, 6=net, 7=keychain, 8=other"},
              @"after": @{@"type": @"integer", @"minimum": @0},
              @"before": @{@"type": @"integer", @"minimum": @1},
              @"seq_field": @{@"type": @"string", @"enum": @[@"archive", @"agent"], @"description": @"Sequence space for after/before: 'archive' (default SQLite seq) or 'agent' (in-process agentSeq)"},
              @"limit": @{@"type": @"integer", @"minimum": @1, @"maximum": @500},
          }}},
        @{@"name": @"clear_app_events", @"description": @"Delete all stored events on the device for one app bundle.",
          @"inputSchema": @{@"type": @"object", @"required": @[@"bundleId"], @"properties": @{
              @"bundleId": @{@"type": @"string"},
          }}},
        @{@"name": @"get_injection_scope", @"description": @"Read the enabled bundle list the loader injects into.",
          @"inputSchema": @{@"type": @"object", @"properties": @{}}},


        @{@"name": @"set_injection_scope", @"description": @"Add or remove bundle IDs from the injection scope (writes take effect on next app launch).",
          @"inputSchema": @{@"type": @"object", @"properties": @{
              @"add": @{@"type": @"array", @"items": @{@"type": @"string"}},
              @"remove": @{@"type": @"array", @"items": @{@"type": @"string"}},
          }}},
        @{@"name": @"relaunch_app", @"description": @"Kill a target app by bundle ID and reopen it so scope changes apply.",
          @"inputSchema": @{@"type": @"object", @"required": @[@"bundleId"], @"properties": @{
              @"bundleId": @{@"type": @"string"},
              @"processGenerations":@{@"type":@"array",@"maxItems":@32,@"uniqueItems":@YES,@"items":@{@"type":@"string"}},
          }}},
        @{@"name": @"get_process_identity",
          @"description": @"Read one live process. Multiple processes of one app are selected by processGeneration.",
          @"inputSchema": @{@"type": @"object", @"required": @[@"bundleId"], @"properties": @{
              @"bundleId": @{@"type": @"string"},
              @"processGeneration": @{@"type": @"string"},
          }}},
        @{@"name":@"stop_app",@"description":@"Explicitly stop one installed application after exact executable ownership checks. Optional processGenerations fences the observed process set; never restarts or shells out.",@"inputSchema":@{@"type":@"object",@"required":@[@"bundleId"],@"additionalProperties":@NO,@"properties":@{@"bundleId":@{@"type":@"string"},@"processGenerations":@{@"type":@"array",@"maxItems":@32,@"uniqueItems":@YES,@"items":@{@"type":@"string"}}}}},
        @{@"name":@"get_session_settings",@"description":@"Read persisted device-session limits and revision.",@"inputSchema":@{@"type":@"object",@"additionalProperties":@NO,@"properties":@{}}},
        @{@"name":@"set_session_settings",@"description":@"Persist device-session limits using the observed revision; never change injection or application capture settings.",@"inputSchema":@{@"type":@"object",@"required":@[@"revision",@"deviceSession"],@"additionalProperties":@NO,@"properties":@{@"revision":@{@"type":@"string"},@"deviceSession":@{@"type":@"object"}}}},
        @{@"name":@"oop_memory_read",@"description":@"Mode-0 out-of-process root Mach memory read (mach_vm_read_overwrite) up to 256 KiB without dylib injection.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid",@"addr",@"size"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"addr":@{@"type":@"string",@"pattern":@"^0x[0-9a-fA-F]{1,16}$"},
              @"size":@{@"type":@"integer",@"minimum":@1,@"maximum":@262144},
          }}},
        @{@"name":@"oop_memory_read_batch",@"description":@"Mode-0 out-of-process batch Mach memory read of up to 16 {addr, size} descriptors (<= 64 KiB total) via a single task_for_pid without dylib injection.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid",@"ranges"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"ranges":@{@"type":@"array",@"minItems":@1,@"maxItems":@16,@"items":@{
                  @"type":@"object",@"required":@[@"addr",@"size"],@"additionalProperties":@NO,@"properties":@{
                      @"addr":@{@"type":@"string",@"pattern":@"^0x[0-9a-fA-F]{1,16}$"},
                      @"size":@{@"type":@"integer",@"minimum":@1,@"maximum":@65536},
                  }}},
          }}},
        @{@"name":@"oop_scan_crypto",@"description":@"Mode-0 out-of-process Mach VM scan for live AES-128/256 key schedules, crypto constants (AES S-box/InvSbox/Te0, SHA-256, SM4, ChaCha20), and 16KB-512KB high-entropy white-box LUTs without injection.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"max_regions":@{@"type":@"integer",@"minimum":@1,@"maximum":@2048},
              @"max_hits":@{@"type":@"integer",@"minimum":@1,@"maximum":@128},
              @"scan_mode":@{@"type":@"string",@"enum":@[@"all",@"keys",@"luts"]},
              @"max_bytes_mb":@{@"type":@"integer",@"minimum":@1,@"maximum":@256},
          }}},
        @{@"name":@"oop_sample_threads",@"description":@"Mode-0 out-of-process ARM64 thread_get_state PC/LR/SP hotspot sampler (annotated with image+rva via TASK_DYLD_INFO) to locate VMP dispatchers with zero __TEXT modification.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"samples":@{@"type":@"integer",@"minimum":@1,@"maximum":@100},
              @"interval_ms":@{@"type":@"integer",@"minimum":@1,@"maximum":@100},
          }}},
        @{@"name":@"oop_hw_watch",@"description":@"Mode-0 out-of-process ARM64 hardware execution/data breakpoint via idhjd Mach exception port and ARM_DEBUG_STATE64 with per-thread single-step re-arm (zero __TEXT patch, zero x30 corruption).",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid",@"addr"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"addr":@{@"type":@"string",@"pattern":@"^0x[0-9a-fA-F]{1,16}$"},
              @"mode":@{@"type":@"string",@"enum":@[@"x",@"r",@"w",@"rw"]},
              @"width":@{@"type":@"integer",@"minimum":@1,@"maximum":@8},
              @"max_hits":@{@"type":@"integer",@"minimum":@1,@"maximum":@128},
              @"duration_ms":@{@"type":@"integer",@"minimum":@50,@"maximum":@10000},
              @"full_regs":@{@"type":@"boolean"},
              @"mem_size":@{@"type":@"integer",@"minimum":@0,@"maximum":@256},
              @"stack_bytes":@{@"type":@"integer",@"minimum":@0,@"maximum":@32768},
              @"capture_simd":@{@"type":@"boolean"},
          }}},
        @{@"name":@"oop_list_images",@"description":@"Mode-0 out-of-process Mach-O loaded image list via TASK_DYLD_INFO (resolve ASLR base/slide/uuid/text_size/path without dylib injection).",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"query":@{@"type":@"string"},
              @"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@2048},
              @"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@512},
          }}},
        @{@"name":@"oop_vm_regions",@"description":@"Mode-0 out-of-process Mach VM region table via mach_vm_region_recurse without dylib injection.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"pid"],@"additionalProperties":@NO,@"properties":@{
              @"pid":@{@"type":@"integer",@"minimum":@2,@"maximum":@2147483647},
              @"min_size":@{@"type":@"integer",@"minimum":@0,@"maximum":@1073741824},
              @"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@8192},
              @"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@512},
          }}},
    ];
}

NSArray<NSDictionary *> *IDHDeviceOperations(void) {
    static NSArray *operations;static dispatch_once_t once;
    dispatch_once(&once, ^{
    NSMutableArray *out = [NSMutableArray new];
    NSSet *reads=[NSSet setWithArray:@[@"generate_device_profile",@"get_app_settings",@"list_installed_apps",@"read_app_events",@"get_injection_scope",@"get_process_identity",@"get_session_settings",@"oop_memory_read",@"oop_memory_read_batch",@"oop_scan_crypto",@"oop_sample_threads",@"oop_hw_watch",@"oop_list_images",@"oop_vm_regions"]];
    for(NSDictionary *d in device_definitions())
        [out addObject:@{@"name":d[@"name"],@"description":d[@"description"],@"inputSchema":IDHCapabilityStrictSchema(d[@"inputSchema"]),
            @"readOnly":[reads containsObject:d[@"name"]]?@YES:@NO,@"requiresProcess":@NO,@"origin":@"device"}];
    operations=[out copy];
    });
    return operations;
}
NSDictionary *IDHValidateDeviceRequest(id raw) {
    if(![raw isKindOfClass:NSDictionary.class])return IDHCapabilityError(@"invalid_request",nil);
    NSDictionary *r=raw;
    if(r.count!=4 || ![r[@"protocol"] isEqual:IDH_DEVICE_PROTOCOL] ||
       ![r[@"requestId"] isKindOfClass:NSString.class] || ![r[@"requestId"] lengthOfBytesUsingEncoding:NSUTF8StringEncoding] ||
       [r[@"requestId"] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>128 ||
       ![r[@"operation"] isKindOfClass:NSString.class] || ![r[@"operation"] length] ||
       [r[@"operation"] lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>64 ||
       ![r[@"arguments"] isKindOfClass:NSDictionary.class])return IDHCapabilityError(@"invalid_request",nil);
    NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_."];
    if([r[@"operation"] rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound)return IDHCapabilityError(@"invalid_operation",nil);
    if(![NSJSONSerialization isValidJSONObject:r])return IDHCapabilityError(@"invalid_request",nil);
    NSData *encoded=[NSJSONSerialization dataWithJSONObject:r options:0 error:NULL];
    if(!encoded || encoded.length>IDH_DEVICE_REQUEST_LIMIT)return IDHCapabilityError(@"too_large",@{@"limitBytes":@(IDH_DEVICE_REQUEST_LIMIT)});
    return IDHCapabilitySuccess(r);
}
NSDictionary *IDHDeviceResponse(id requestId, NSDictionary *result) {
    if(!IDHCapabilityResultIsValid(result))result=IDHCapabilityError(@"invalid_capability_result",nil);
    NSMutableDictionary *reply=[result mutableCopy];reply[@"protocol"]=IDH_DEVICE_PROTOCOL;
    reply[@"requestId"]=[requestId isKindOfClass:NSString.class]?requestId:NSNull.null;
    NSData *encoded=[NSJSONSerialization dataWithJSONObject:reply options:0 error:NULL];
    if(!encoded || encoded.length>IDH_DEVICE_RESPONSE_LIMIT){
        reply=[IDHCapabilityError(@"too_large",@{@"limitBytes":@(IDH_DEVICE_RESPONSE_LIMIT)}) mutableCopy];
        reply[@"protocol"]=IDH_DEVICE_PROTOCOL;reply[@"requestId"]=[requestId isKindOfClass:NSString.class]?requestId:NSNull.null;
    }
    return reply;
}
NSDictionary *IDHDomainFromBusinessResult(NSDictionary *result) {
    if(![result isKindOfClass:NSDictionary.class])return IDHCapabilityError(@"invalid_business_result",nil);
    if([result[@"ok"] isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)result[@"ok"])==CFBooleanGetTypeID() && [result[@"ok"] boolValue])
        return IDHCapabilitySuccess(result);
    NSString *code=[result[@"error"] isKindOfClass:NSString.class]?result[@"error"]:@"operation_failed";
    return IDHCapabilityError(code,result);
}
