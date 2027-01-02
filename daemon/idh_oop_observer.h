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

// Zero-invasion, read-only offline injection diagnosis (no task_for_pid, no process mutation).
// Inspects KERN_PROCARGS2 env flags, on-disk Mach-O __RESTRICT segment, and Choicy/hiding tweaks
// so users and AI agents can distinguish upstream jailbreak-injection suppression from IDH bugs.
NSDictionary *IDHOopParseProcArgs2Env(const uint8_t *buf, size_t len);
BOOL IDHOopBinaryHasRestrictSegment(NSString *execPath);
NSDictionary *IDHOopCheckChoicyPrefs(NSString *bundle, NSString *prefsPath);
NSDictionary *IDHOopDiagnoseOfflineBundle(NSString *bundle, BOOL scopeEnabled, BOOL modeEnabled, BOOL protectedCore);
