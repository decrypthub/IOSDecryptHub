#import <Foundation/Foundation.h>

// Mode-0 Root Out-of-Process Mach Observation Engine for idhjd.
// Operates strictly out-of-process via task_for_pid / mach_vm_read_overwrite /
// mach_vm_region_recurse / thread_get_state / Mach exception ARM_DEBUG_STATE64.
// Zero dylib injection, zero __TEXT inline patching, zero x30 corruption.

NSDictionary *IDHOopMemoryRead(NSDictionary *arguments);
NSDictionary *IDHOopMemoryReadBatch(NSDictionary *arguments);
NSDictionary *IDHOopScanCrypto(NSDictionary *arguments);
NSDictionary *IDHOopSampleThreads(NSDictionary *arguments);
NSDictionary *IDHOopHwWatch(NSDictionary *arguments);
NSDictionary *IDHOopListImages(NSDictionary *arguments);
NSDictionary *IDHOopVmRegions(NSDictionary *arguments);
