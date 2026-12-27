#import <Foundation/Foundation.h>
#import "../daemon/idh_oop_observer.h"
#import "../daemon/idh_oop_observer.inc.m"

// Standalone signed iOS CLI runner for Mode-0 out-of-process Mach observation verification.
// Invokes exact production IDHOopMemoryRead / IDHOopScanCrypto / IDHOopSampleThreads / IDHOopHwWatch
// against a specified live PID without modifying the installed system idhjd daemon.

static void printJSON(NSDictionary *dict) {
    NSData *data = [NSJSONSerialization dataWithJSONObject:dict options:0 error:NULL];
    if (data) {
        fwrite(data.bytes, 1, data.length, stdout);
        fputc('\n', stdout);
    } else {
        puts("{\"ok\":false,\"error\":\"json_encode_failed\"}");
    }
    fflush(stdout);
}

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (argc < 3) {
            fprintf(stderr, "usage: idh_oop_selftest <read|scan|sample|hwwatch> <pid> [args...]\n");
            return 2;
        }
        NSString *cmd = [NSString stringWithUTF8String:argv[1]];
        int pid = atoi(argv[2]);
        NSDictionary *res = nil;

        if ([cmd isEqualToString:@"read"]) {
            if (argc < 5) { fprintf(stderr, "read <pid> <hex_addr> <size>\n"); return 2; }
            res = IDHOopMemoryRead(@{
                @"pid": @(pid),
                @"addr": [NSString stringWithUTF8String:argv[3]],
                @"size": @(atoi(argv[4])),
            });
        } else if ([cmd isEqualToString:@"scan"]) {
            int maxRegions = argc >= 4 ? atoi(argv[3]) : 256;
            int maxHits = argc >= 5 ? atoi(argv[4]) : 32;
            res = IDHOopScanCrypto(@{
                @"pid": @(pid),
                @"max_regions": @(maxRegions),
                @"max_hits": @(maxHits),
            });
        } else if ([cmd isEqualToString:@"sample"]) {
            int samples = argc >= 4 ? atoi(argv[3]) : 15;
            int intervalMs = argc >= 5 ? atoi(argv[4]) : 5;
            res = IDHOopSampleThreads(@{
                @"pid": @(pid),
                @"samples": @(samples),
                @"interval_ms": @(intervalMs),
            });
        } else if ([cmd isEqualToString:@"hwwatch"]) {
            if (argc < 4) { fprintf(stderr, "hwwatch <pid> <hex_addr> [mode] [width] [max_hits] [duration_ms]\n"); return 2; }
            NSString *mode = argc >= 5 ? [NSString stringWithUTF8String:argv[4]] : @"x";
            int width = argc >= 6 ? atoi(argv[5]) : 4;
            int maxHits = argc >= 7 ? atoi(argv[6]) : 2;
            int durationMs = argc >= 8 ? atoi(argv[7]) : 3000;
            res = IDHOopHwWatch(@{
                @"pid": @(pid),
                @"addr": [NSString stringWithUTF8String:argv[3]],
                @"mode": mode,
                @"width": @(width),
                @"max_hits": @(maxHits),
                @"duration_ms": @(durationMs),
            });
        } else {
            res = @{@"ok": @NO, @"error": @"unknown_command"};
        }
        printJSON(res ?: @{@"ok": @NO, @"error": @"nil_result"});
        return [res[@"ok"] boolValue] ? 0 : 1;
    }
}
