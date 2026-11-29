// Shared fixture extension only. Actual dh_files.m runs with test-owned roots;
// Mach-O symbol data is controlled, but actual HTTP Symbol handlers run.
__thread int dh_in_hook;
static _Atomic unsigned resourceLeafCalls;
static NSMutableData *largeFileBytes;
static NSLock *targetLock;
static NSMutableArray *observedTargets;

NSString *IDHFixtureFilesContainer(void) {
    atomic_fetch_add(&resourceLeafCalls,1);
    return [IDHSessionStateDirectory stringByAppendingPathComponent:[DHProcessGeneration() isEqual:generationA]?@"SandboxA":@"SandboxB"];
}
static void observeResourceRequest(int fd) {
    char bytes[2048];ssize_t count=recv(fd,bytes,sizeof(bytes),MSG_PEEK);
    if(count<=0)return;NSString *text=[[NSString alloc] initWithBytes:bytes length:(NSUInteger)count encoding:NSUTF8StringEncoding];
    NSString *line=[text componentsSeparatedByString:@"\r\n"].firstObject;
    [targetLock lock];if(line)[observedTargets addObject:line];[targetLock unlock];
}
int dh_symtab_image_count(void){atomic_fetch_add(&resourceLeafCalls,1);return 1;}
void dh_symtab_image_name(__unused int i,char *out,size_t n,int *main){strlcpy(out,[DHProcessGeneration() isEqual:generationA]?"IMAGE_FROM_A":"IMAGE_FROM_B",n);if(main)*main=1;}
int dh_symtab_imports(__unused int i,const char *q,int limit,dh_sym_cb cb,void *context){
    NSArray *names=[DHProcessGeneration() isEqual:generationA]?@[@"SYMBOL_FROM_A_1",@"SYMBOL_FROM_A_2"]:@[@"SYMBOL_FROM_B_1",@"SYMBOL_FROM_B_2"];
    int total=0,shown=0;for(NSString *name in names){if(q && !strstr(name.UTF8String,q))continue;total++;if(cb && shown<limit){cb(name.UTF8String,context);shown++;}}return total;
}

// === RESOURCE_SETUP ===
 targetLock=[NSLock new];observedTargets=[NSMutableArray new];
 CHECK(([IDHProcessResourceBoundQuery(@"path=Documents&&bindingToken=keep%2Bbinding%3Dvalue&",generationA) isEqual:[NSString stringWithFormat:@"path=Documents&&bindingToken=keep%%2Bbinding%%3Dvalue&&processGeneration=%@",generationA]]));
 largeFileBytes=[NSMutableData dataWithLength:1024*1024+37];memset(largeFileBytes.mutableBytes,'A',largeFileBytes.length);
 for(NSString *which in @[@"A",@"B"]){
  NSString *root=[state stringByAppendingPathComponent:[@"Sandbox" stringByAppendingString:which]];
  for(NSString *dir in @[@"Documents",@"Library",@"tmp"])CHECK([[NSFileManager defaultManager] createDirectoryAtPath:[root stringByAppendingPathComponent:dir] withIntermediateDirectories:YES attributes:nil error:NULL]);
  NSString *text=[@"FILE_FROM_" stringByAppendingString:which];NSData *bytes=[text dataUsingEncoding:NSUTF8StringEncoding];
  CHECK([bytes writeToFile:[root stringByAppendingPathComponent:@"Documents/evidence.txt"] atomically:YES]);
  CHECK([bytes writeToFile:[root stringByAppendingPathComponent:@"Documents/space evidence.txt"] atomically:YES]);
  CHECK([largeFileBytes writeToFile:[root stringByAppendingPathComponent:@"Documents/big.txt"] atomically:YES]);
  const unsigned char binary[]={0,255,65,0};CHECK([[NSData dataWithBytes:binary length:sizeof(binary)] writeToFile:[root stringByAppendingPathComponent:@"Documents/binary.bin"] atomically:YES]);
 }

// === RESOURCE_CHECKS ===
 NSString *files=@"/api/apps/owned.demo/tools/files",*symbols=@"/api/apps/owned.demo/tools/symbols";
 NSString *token=@"bindingToken=keep%2Bbinding%3Dvalue";
 NSDictionary *listing=request(proxyPort,@"GET",[files stringByAppendingString:@"?path=Documents"]);
 CHECK([listing[@"status"] intValue]==200 && receiptOK(listing,generationA) && [listing[@"json"][@"entries"] count]==4);fact(@"Files_unique_live_bound_without_PC_generation",listing);
 NSDictionary *preview=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@/preview?path=Documents%%2Fspace%%20evidence.txt&limit=3&%@",files,token]);
 CHECK([preview[@"status"] intValue]==200 && receiptOK(preview,generationA) && [preview[@"json"][@"text"] isEqual:@"FIL"] && [preview[@"json"][@"truncated"] boolValue]);fact(@"Files_actual_preview_limit_and_encoded_path",preview);
 [targetLock lock];NSString *observed=[observedTargets.lastObject copy];[targetLock unlock];CHECK([observed containsString:token] && [observed containsString:@"path=Documents%2Fspace%20evidence.txt&limit=3"] && [observed containsString:[@"processGeneration=" stringByAppendingString:generationA]]);
 NSDictionary *hex=request(proxyPort,@"GET",[files stringByAppendingString:@"/preview?path=Documents/binary.bin"]);CHECK([hex[@"status"] intValue]==200 && receiptOK(hex,generationA) && [hex[@"json"][@"format"] isEqual:@"hex"] && [hex[@"json"][@"text"] containsString:@"00 ff 41 00"]);fact(@"Files_actual_hex_preview",hex);
 NSDictionary *limited=request(proxyPort,@"GET",[files stringByAppendingString:@"/preview?path=Documents/big.txt&limit=9999999"]);CHECK([limited[@"status"] intValue]==200 && [limited[@"json"][@"text"] length]==512*1024 && [limited[@"json"][@"truncated"] boolValue]);
 NSDictionary *download=request(proxyPort,@"GET",[files stringByAppendingString:@"/download?path=Documents/big.txt"]);CHECK([download[@"status"] intValue]==200 && receiptOK(download,generationA) && [download[@"body"] isEqual:largeFileBytes]);fact(@"Files_full_1048613_byte_download_not_preview_slice",download);
 for(NSArray *bad in @[@[@"Documents/../escape",@400],@[@"etc/passwd",@403],@[@"Documents/missing",@404]]){NSDictionary *r=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@/preview?path=%@",files,bad[0]]);CHECK([r[@"status"] isEqual:bad[1]] && receiptOK(r,generationA));fact(@"Files_original_path_restriction_or_error_preserved",r);}
 NSDictionary *images=request(proxyPort,@"GET",[symbols stringByAppendingString:@"/images"]);CHECK([images[@"status"] intValue]==200 && receiptOK(images,generationA) && [images[@"json"][@"images"][0][@"name"] isEqual:@"IMAGE_FROM_A"]);fact(@"Symbols_actual_images_handler",images);
 NSDictionary *syms=request(proxyPort,@"GET",[symbols stringByAppendingString:@"?img=0&limit=1&q=FROM_A"]);CHECK([syms[@"status"] intValue]==200 && receiptOK(syms,generationA) && [syms[@"json"][@"shown"] isEqual:@1] && [syms[@"json"][@"total"] isEqual:@2]);fact(@"Symbols_actual_query_and_limit_preserved",syms);
 NSDictionary *badImage=request(proxyPort,@"GET",[symbols stringByAppendingString:@"?img=99"]);CHECK([badImage[@"status"] intValue]==400 && receiptOK(badImage,generationA) && [badImage[@"json"][@"error"] isEqual:@"bad img index"]);fact(@"Symbols_actual_error_receipt_preserved",badImage);
 NSArray *paths=@[@"files?path=Documents",@"files/preview?path=Documents/evidence.txt",@"files/download?path=Documents/evidence.txt",@"symbols/images",@"symbols?img=0"];
 for(NSString *relative in paths){NSString *join=[relative containsString:@"?"]?@"&":@"?";
  NSString *internal=[@"/api/" stringByAppendingString:relative];unsigned before=atomic_load(&resourceLeafCalls);
  NSDictionary *missing=request(portA,@"GET",internal);CHECK([missing[@"status"] intValue]==400 && receiptOK(missing,generationA));
  NSDictionary *directB=request(portB,@"GET",[NSString stringWithFormat:@"%@%@processGeneration=%@",internal,join,generationA]);CHECK([directB[@"status"] intValue]==409 && receiptOK(directB,generationB));CHECK(atomic_load(&resourceLeafCalls)==before);
  NSString *public=[@"/api/apps/owned.demo/tools/" stringByAppendingString:relative];
  NSDictionary *wrong=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@%@processGeneration=%@",public,join,generationB]);CHECK([wrong[@"status"] intValue]==409);
  for(NSString *selector in @[@"bad",[NSString stringWithFormat:@"%@&%%70rocessGeneration=%@",generationA,generationA]]){NSDictionary *r=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@%@processGeneration=%@",public,join,selector]);CHECK([r[@"status"] intValue]==400);}
 }
 // A second live OS PID is a controlled presence seam, not a fabricated
 // processIdentity implementation. Actual multi-process selection must refuse.
 NSTask *second=[NSTask new];second.executableURL=[NSURL fileURLWithPath:@"/bin/sleep"];second.arguments=@[@"20"];CHECK([second launchAndReturnError:NULL]);
 @try {
  __block NSDictionary *noted;dispatch_sync(stateQueue,^{noted=[service handleLocalMessage:@{@"protocol":@(IDH_SESSION_PROTOCOL),@"action":@"agent_presence",@"processGeneration":generationB,@"agentBuild":@DH_VERSION_STR,@"httpPort":@(portB)} executable:executable pid:second.processIdentifier audit:NSData.data];});CHECK([noted[@"ok"] boolValue]);
  for(NSString *relative in paths){NSString *public=[@"/api/apps/owned.demo/tools/" stringByAppendingString:relative];NSDictionary *ambiguous=request(proxyPort,@"GET",public);CHECK([ambiguous[@"status"] intValue]==409 && [ambiguous[@"json"][@"error"] isEqual:@"process_generation_required"]);fact(@"Multiple_live_generations_refuse_to_guess",ambiguous);}
  NSDictionary *explicitA=request(proxyPort,@"GET",[NSString stringWithFormat:@"%@/preview?path=Documents/evidence.txt&processGeneration=%@",files,generationA]);CHECK([explicitA[@"status"] intValue]==200 && receiptOK(explicitA,generationA) && [explicitA[@"json"][@"text"] isEqual:@"FILE_FROM_A"]);
 } @finally {if(second.running)[second terminate];[second waitUntilExit];}
 dispatch_sync(stateQueue,^{[service expire];});
 advertise(portB);
 for(NSString *relative in paths){NSString *public=[@"/api/apps/owned.demo/tools/" stringByAppendingString:relative];NSString *join=[relative containsString:@"?"]?@"&":@"?";
  for(NSString *selector in @[@"",[NSString stringWithFormat:@"%@processGeneration=%@",join,generationA]]){unsigned before=atomic_load(&resourceLeafCalls);NSDictionary *reused=request(proxyPort,@"GET",[public stringByAppendingString:selector]);CHECK([reused[@"status"] intValue]==409 && [reused[@"json"][@"error"] isEqual:@"process_source_mismatch"] && !reused[@"headers"][@"x-idh-process-generation"] && atomic_load(&resourceLeafCalls)==before);fact(selector.length?@"Explicit_A_Port_reused_B_body_withheld":@"Unique_A_Port_reused_B_body_withheld",reused);}
 }
 advertise(rawPort);unsigned failures=0;
 for(NSString *relative in paths)for(NSNumber *mode in @[@1,@2,@3,@4,@5,@7,@8,@9,@10]){atomic_store(&rawMode,mode.unsignedIntValue);NSDictionary *r=request(proxyPort,@"GET",[@"/api/apps/owned.demo/tools/" stringByAppendingString:relative]);CHECK([r[@"status"] intValue]==409 && [r[@"json"][@"error"] isEqual:@"process_source_mismatch"] && !r[@"headers"][@"x-idh-process-generation"]);NSString *body=[[NSString alloc] initWithData:r[@"body"] encoding:NSUTF8StringEncoding];CHECK(![body containsString:@"UNTRUSTED_BINARY"] && ![body containsString:@"FILE_FROM_B"]);failures++;}
 atomic_store(&rawMode,6);NSDictionary *matchingError=request(proxyPort,@"GET",[files stringByAppendingString:@"/preview?path=Documents/missing"]);CHECK([matchingError[@"status"] intValue]==404 && receiptOK(matchingError,generationA) && [matchingError[@"json"][@"error"] isEqual:@"owned_not_ready"]);fact(@"Matching_error_source_keeps_original_error_body",matchingError);
 advertise(portA);
 printf("PASS common process resource fence: Files directory/preview/full1048613B download + Symbols images/query; unique live binding; internal noG/stale rejected before handlers; explicit selector/duplicates; actual multi-PID ambiguity; path/preview512KiB/text/hex/query-token unchanged; port-reused B blocked; %u missing/wrong/duplicate/folded/error-source bodies withheld\n",failures);
