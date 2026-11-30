// memory domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_vm_map.h"
#import "dh_event.h"
#import "log_store.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>

static NSDictionary *tool_memory_mapping(NSDictionary *args) {
    id value=args[@"address"];if(![value isKindOfClass:NSString.class])return tool_err(@"address must be a hexadecimal string");
    const char *text=[value UTF8String];if(!text)return tool_err(@"address must be UTF8");size_t length=strlen(text);
    if(length<3 || length>18 || [value length]!=length || strncmp(text,"0x",2))return tool_err(@"address must be a 0x-prefixed 64-bit hexadecimal string");
    uint64_t address=0;for(size_t i=2;i<length;i++){char c=text[i];unsigned digit=c>='0' && c<='9'?c-'0':c>='a' && c<='f'?c-'a'+10:c>='A' && c<='F'?c-'A'+10:16;if(digit>15)return tool_err(@"invalid hexadecimal address");address=(address<<4)|digit;}
    DHVMMapping mapping=dh_vm_mapping(address);NSMutableArray *steps=[NSMutableArray array];
    for(unsigned i=0;i<mapping.count;i++) {DHVMRegion *r=&mapping.steps[i];[steps addObject:@{
        @"queryAddress":[NSString stringWithFormat:@"0x%llx",r->inputAddress],@"start":[NSString stringWithFormat:@"0x%llx",r->start],@"length":[NSString stringWithFormat:@"0x%llx",r->length],
        @"requestedDepth":@(r->requestedDepth),@"depth":@(r->depth),@"isSubmap":@(r->isSubmap!=0),@"protection":@(r->protection),@"maxProtection":@(r->maxProtection),@"kernelError":@(r->kernelError)}];}
    return tool_ok(@{@"processGeneration":DHProcessGeneration(),@"address":value,@"found":@(mapping.found!=0),@"executable":@(dh_vm_executable(&mapping)!=0),@"kernelError":@(mapping.kernelError),@"limitReached":@(mapping.limitReached!=0),@"outsideReturnedRegion":@(mapping.invalidRegion!=0),@"walk":steps,@"maxQueries":@DH_VM_WALK_MAX});
}

// symbolicate —— 地址 -> 镜像 + 包含函数 + 有来源/置信度的符号标签
static NSString *format_hexdump(uint64_t base, const uint8_t *buf, int n) {
    NSMutableString *s = [NSMutableString string];
    for (int i = 0; i < n; i += 16) {
        [s appendFormat:@"%016llx  ", base + (uint64_t)i];
        NSMutableString *asc = [NSMutableString string];
        for (int j = 0; j < 16; j++) {
            if (i + j < n) {
                uint8_t c = buf[i + j];
                [s appendFormat:@"%02x ", c];
                [asc appendFormat:@"%c", (c >= 32 && c < 127) ? c : '.'];
            } else {
                [s appendString:@"   "];
            }
            if (j == 7) [s appendString:@" "];
        }
        [s appendFormat:@" |%@|\n", asc];
    }
    return s;
}

// read_memory —— 读内存并 hexdump
static NSDictionary *tool_read_memory(NSDictionary *args) {
    NSString *addrStr = args[@"address"];
    NSNumber *sizeNum = args[@"size"];
    if (![addrStr isKindOfClass:NSString.class]) return tool_err(@"missing 'address'");
    uint64_t addr = strtoull(addrStr.UTF8String, NULL, 0);
    size_t size = [sizeNum isKindOfClass:NSNumber.class] ? (size_t)sizeNum.unsignedLongLongValue : 256;
    if (size == 0) size = 256;

    uint8_t buf[4096];
    int got = analysis_read_memory(addr, size, buf, sizeof(buf));
    if (got == -2) return tool_err([NSString stringWithFormat:@"memory not readable at 0x%llx", addr]);
    if (got < 0)  return tool_err(@"invalid arguments");

    NSString *hex = DHHexFromData([NSData dataWithBytes:buf length:got]);
    return tool_ok(@{
        @"address": [NSString stringWithFormat:@"0x%llx", addr],
        @"size": @(got),
        @"hex": hex,
        @"hexdump": format_hexdump(addr, buf, got),
    });
}

// search_memory —— 在 [address, address+length) 搜索 pattern(hex) 或 string
static NSDictionary *tool_search_memory(NSDictionary *args) {
    NSString *addrStr = args[@"address"];
    NSNumber *lenNum  = args[@"length"];
    if (![addrStr isKindOfClass:NSString.class]) return tool_err(@"missing 'address'");
    if (![lenNum isKindOfClass:NSNumber.class])  return tool_err(@"missing 'length'");
    uint64_t addr = strtoull(addrStr.UTF8String, NULL, 0);
    size_t length = (size_t)lenNum.unsignedLongLongValue;

    NSData *pat = nil;
    if ([args[@"string"] isKindOfClass:NSString.class])
        pat = [args[@"string"] dataUsingEncoding:NSUTF8StringEncoding];
    else if ([args[@"pattern"] isKindOfClass:NSString.class])
        pat = DHDataFromHex(args[@"pattern"]);
    if (pat.length == 0) return tool_err(@"provide 'string' or 'pattern' (hex)");

    uint64_t hits[256];
    int n = analysis_search_memory(addr, length, pat.bytes, pat.length, hits, 256);
    if (n < 0) return tool_err(@"invalid arguments");
    NSMutableArray *arr = [NSMutableArray arrayWithCapacity:n];
    for (int i = 0; i < n; i++) [arr addObject:[NSString stringWithFormat:@"0x%llx", hits[i]]];
    return tool_ok(@{
        @"count": @(n),
        @"truncated": (n == 256) ? @YES : @NO,
        @"hits": arr,
    });
}

// get_macho_info —— 列举 App bundle 内已加载镜像

NSDictionary *DHCapabilityMemoryExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"get_memory_mapping"]) return tool_memory_mapping(args);
    if ([name isEqualToString:@"read_memory"]) return tool_read_memory(args);
    if ([name isEqualToString:@"search_memory"]) return tool_search_memory(args);
    return nil;
}
