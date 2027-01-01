#import "dh_capability_domains.h"

// Authoritative process operation schemas. No execution, transport or UI dependency.
NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void) {
    NSArray *base = @[
        @{
            @"name": @"get_capabilities",
            @"description": @"Handshake — call FIRST. Returns plugin version, jailbreak packaging variant (rootless/roothide), CPU arch, current phase (observe|override), and per-tier hook capability flags (hook_import/hook_method/unpack). Also returns guidance.whenNoCryptoEvents: when standard crypto hooks (CCCrypt/EVP/SecKey) show no events but network traffic is encrypted, enumerate pointer+length imports (mlock/memcpy/read/send/getrandom) and capture at call time with hook_import(capture_memory) instead of attempting unsupported hooks.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"disassemble",
            @"description": @"Disassemble a hex byte string into structured instructions (ARM64/ARM/Thumb): typed operands, explicit register access, control-flow groups/targets, and bounded ARM64 MOVZ/MOVN/MOVK constant reconstruction. Constant tracking is linear and resets at control-flow boundaries; it is not CFG analysis.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"bytes": @{@"type": @"string", @"description": @"Hex-encoded machine code, e.g. \"fd7bbfa9\""},
                    @"address": @{@"type": @"string", @"description": @"Base address for listing, e.g. \"0x100000000\" (default 0)"},
                    @"arch": @{@"type": @"string", @"enum": @[@"arm64", @"arm", @"thumb"], @"description": @"Default arm64"},
                },
                @"required": @[@"bytes"],
            },
        },
        @{
            @"name": @"analyze_function",
            @"description": @"Read `size` bytes from process memory at `address` and return structured instructions. Includes typed operands/register access and bounded ARM64 move-wide constant reconstruction. Safe against unmapped addresses.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"address": @{@"type": @"string", @"description": @"In-process address, e.g. \"0x1029ac000\""},
                    @"size": @{@"type": @"number", @"description": @"Bytes to read (capped at 65536)"},
                    @"arch": @{@"type": @"string", @"enum": @[@"arm64", @"arm", @"thumb"], @"description": @"Default arm64"},
                },
                @"required": @[@"address", @"size"],
            },
        },
        @{
            @"name": @"disassemble_function",
            @"description": @"Disassemble the function containing `address` into structured instructions. LC_FUNCTION_STARTS normalizes an interior address to the real function start. Import/ObjC stubs (__stubs/__auth_stubs/__objc_stubs) return only that single stub (typically 3 instructions) with resolved stub_target/symbol instead of scanning across the stub table. Non-executable data sections (e.g. __TEXT,__const / __DATA) are rejected with guidance to use read_memory. Use byte_offset=next_byte_offset to page within a function (1024 instructions per response).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"address": @{@"type": @"string", @"description": @"Function start address, e.g. \"0x1029ac000\""},
                    @"max_bytes": @{@"type": @"number", @"description": @"Read cap before forced stop (default 4096, max 65536)"},
                    @"byte_offset": @{@"type": @"number", @"description": @"Aligned byte offset from resolved function start (default 0). Continue using next_byte_offset; requires function metadata."},
                    @"arch": @{@"type": @"string", @"enum": @[@"arm64", @"arm", @"thumb"], @"description": @"Default arm64"},
                },
                @"required": @[@"address"],
            },
        },
        @{
            @"name": @"resolve_symbol",
            @"description": @"Resolve an exported/dynamic symbol to its runtime address via dlsym using the required `symbol`. Feed the result to disassemble_function.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"symbol": @{@"type": @"string", @"description": @"Symbol name, e.g. \"CCCrypt\" (no leading underscore)"},
                },
                @"required": @[@"symbol"],
            },
        },
        @{@"name":@"get_memory_mapping",@"description":@"Read the current process mapping at an address, following nested submaps while retaining the original query. Reports actual leaf protection and bounded raw kernel walk; does not grant permissions or modify mappings.",@"inputSchema":@{@"type":@"object",@"required":@[@"address"],@"properties":@{@"address":@{@"type":@"string"}}}},
        @{
            @"name": @"symbolicate",
            @"description": @"Resolve an address to its image, Mach-O segment/section, kind (code|stub|data|unknown), and containing function or stub target. LC_FUNCTION_STARTS takes precedence over dladdr for code; non-code/data sections (e.g. __TEXT,__const / __DATA) never return low-confidence large-offset dladdr_nearest pseudo-symbols (they return found=false, kind='data' unless an exact offset-0 symbol matches).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"address": @{@"type": @"string", @"description": @"In-process address, e.g. \"0x1029ac1f8\""},
                },
                @"required": @[@"address"],
            },
        },
        @{
            @"name": @"objc_resolve_imp",
            @"description": @"Resolve an ObjC selector to its current runtime IMP address. The current IMP may already be swizzled by another plugin; this tool does not claim to recover the pre-swizzle implementation. Returns declaring class, owner image, symbol, type encoding, and PAC-normalized address.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"selector": @{@"type": @"string", @"description": @"Selector, e.g. \"setRawT:\" or \"syncUpdateTWithUxd:tmpModel:\""},
                    @"class": @{@"type": @"string", @"description": @"Class name, e.g. \"WBValidatorModel\". Provide this OR `object`."},
                    @"object": @{@"type": @"string", @"description": @"Live instance address (hex). isa is read safely and matched against the class table — provide this OR `class`."},
                    @"method_type": @{@"type": @"string", @"description": @"\"instance\" (default), \"class\" (+ method, resolved on the metaclass), or \"auto\" (try instance then class)."},
                },
                @"required": @[@"selector"],
            },
        },
        @{
            @"name": @"objc_dump_ivars",
            @"description": @"Dump an Objective-C object's ivar table directly (whole superclass chain), with @encode types, offsets, readable values (NSData→hex, NSString→text, NSNumber→number) and the raw 8-byte slot. Use this when a class's property getters never fire (the SDK reads ivars directly) or when you do not know the field names: class+shared:true reads +sharedInstance, or pass a live object address. Read-only.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"Class name; combine with shared:true to read its +sharedInstance object"},
                    @"object": @{@"type": @"string", @"description": @"Live object address (hex). Provide this OR class+shared."},
                    @"shared": @{@"type": @"boolean", @"description": @"true: call +sharedInstance on the class and dump that object"},
                    @"max_bytes": @{@"type": @"number", @"description": @"Per-value display cap for hex/text (default 128, max 4096)"},
                },
            },
        },
        @{
            @"name": @"objc_export_data",
            @"description": @"Write an object's NSData/NSString ivar atomically without replacing an existing file, under exports/current-process-generation in the Agent's selected persistent directory. class+shared:true reads +sharedInstance, or pass a live object address. Returns actual path, byte count, first 64 bytes as hex, and relativePath only when verified by the existing sandbox file-resource resolver. Missing or unwritable persistent storage is an error; no alternate directory is selected by this operation.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"Class name (with shared:true)"},
                    @"object": @{@"type": @"string", @"description": @"Live object address (hex)"},
                    @"shared": @{@"type": @"boolean", @"description": @"true: use +sharedInstance"},
                    @"ivar": @{@"type": @"string", @"description": @"Ivar/property name, e.g. _pwdTable"},
                    @"name": @{@"type": @"string", @"description": @"Output filename (defaults to the ivar name + .bin)"},
                },
                @"required": @[@"ivar"],
            },
        },
        @{
            @"name": @"objc_call",
            @"description": @"Invoke an Objective-C method using ARM64 NSInvocation (supports double/float, scalars, strings, data, objects, handles, and blocks with optional callback recording). Validates live object pointers via isa check, blocks unsafe GPBMessage alloc/init, skips unsafe -description on placeholder classes, and supports retain:true to pin return values in a bounded TTL handle pool.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"Class name"},
                    @"selector": @{@"type": @"string", @"description": @"Selector, e.g. \"initWithDouble:\" or \"numberWithDouble:\""},
                    @"class_method": @{@"type": @"boolean", @"description": @"true for a +method (default false)"},
                    @"args": @{@"type": @"array", @"description": @"Argument list (0..24 entries): string, null, number (scalar/double/float), {$intptr:N}, or typed descriptor {type:'int|i32|i64|uint|u32|u64|bool|float|double|pointer|ptr|sel|selector|class|object|handle|data|nsdata|nsdata_b64|string|nsstring|cstr|block|noop_block|null|nil', value/hex/base64/arity/record_callback/label}"},
                    @"object": @{@"type": @"string", @"description": @"Live receiver address (hex) or h_... handle id for an instance method"},
                    @"handle": @{@"type": @"string", @"description": @"Retained handle_id returned by a previous retain:true call"},
                    @"extend_handle": @{@"type": @"string", @"description": @"Optional handle_id to refresh TTL in-place (optional retain_ttl_sec)"},
                    @"retain": @{@"type": @"boolean", @"description": @"true to retain the returned ObjC object in the bounded TTL handle pool and return handle_id"},
                    @"retain_ttl_sec": @{@"type": @"number", @"minimum": @1, @"maximum": @600, @"description": @"Optional handle TTL in seconds (default 300, max 600)"},
                    @"release_handle": @{@"type": @"string", @"description": @"Optional handle_id to release from the handle pool"},
                    @"release_handles": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Optional list of handle_ids to release"},
                },
            },
        },
        @{
            @"name": @"objc_build_gpb",
            @"description": @"Safely construct, populate, and optionally serialize or retain a GPBMessage subclass in one atomic call (+message -> runtime-typed setters including double/float/data/handle/nested GPB -> optional -data). Never invokes unsafe GPB alloc/init.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"GPBMessage subclass name"},
                    @"fields": @{@"type": @"object", @"description": @"Map of property/setter names to values (scalars, double/float, strings, {type:'data',hex/base64}, {type:'handle',value}, or nested {class,fields})"},
                    @"serialize": @{@"type": @"boolean", @"description": @"Call -data and return serialized_hex/base64 (default true)"},
                    @"retain": @{@"type": @"boolean", @"description": @"Retain the constructed message in the handle pool and return handle_id (default false)"},
                    @"retain_ttl_sec": @{@"type": @"number", @"minimum": @1, @"maximum": @600, @"description": @"Optional handle TTL in seconds (default 300, max 600)"},
                },
                @"required": @[@"class"],
            },
        },
        @{
            @"name": @"find_instances",
            @"description": @"Find live heap instances of an Objective-C class via bounded Darwin malloc_zone_t enumeration and exact isa matching (with optional subclass matching). Read-only, zero heap blind-scanning.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"Exact Objective-C class name to find live instances of"},
                    @"limit": @{@"type": @"integer", @"minimum": @1, @"maximum": @500, @"description": @"Maximum instances to return (default 50, max 500)"},
                    @"include_subclasses": @{@"type": @"boolean", @"description": @"Also match subclasses of class (default false)"},
                    @"time_budget_ms": @{@"type": @"integer", @"minimum": @200, @"maximum": @8000, @"description": @"Cooperative scan budget in milliseconds (default 5000, max 8000)"},
                },
                @"required": @[@"class"],
            },
        },
        @{
            @"name": @"find_objc_methods",
            @"description": @"Query Objective-C runtime method entities. Lists methods declared directly by matching classes and returns selector, type encoding, current IMP, class image, and current IMP image. Requires at least one filter and is paged. An IMP outside the class image is reported as an observation, not proof of swizzling.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class": @{@"type": @"string", @"description": @"Exact class name; avoids scanning the full class list"},
                    @"class_query": @{@"type": @"string", @"description": @"Case-insensitive substring filter on class name"},
                    @"selector": @{@"type": @"string", @"description": @"Selector filter"},
                    @"match": @{@"type": @"string", @"enum": @[@"exact", @"contains", @"prefix"], @"description": @"Selector match mode (default contains)"},
                    @"image": @{@"type": @"string", @"description": @"Case-insensitive substring filter on declaring class image"},
                    @"imp_image": @{@"type": @"string", @"description": @"Case-insensitive substring filter on current IMP owner image"},
                    @"method_type": @{@"type": @"string", @"enum": @[@"instance", @"class", @"both"], @"description": @"Method kind (default both)"},
                    @"offset": @{@"type": @"number", @"description": @"Paging offset (default 0)"},
                    @"limit": @{@"type": @"number", @"description": @"Max methods returned (default 200, max 500)"},
                },
            },
        },
        @{
            @"name": @"read_memory",
            @"description": @"Read process memory at `address` (up to 256KB per call, returning next_address when truncated). Safe against unmapped addresses. Use encoding='base64' for large tables/buffers; hexdump defaults to true for <=4KB hex reads and false for larger/base64 reads.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"address": @{@"type": @"string", @"description": @"In-process address"},
                    @"size": @{@"type": @"number", @"minimum": @1, @"maximum": @262144, @"description": @"Bytes to read (default 256, max 262144)"},
                    @"encoding": @{@"type": @"string", @"enum": @[@"hex", @"base64"], @"description": @"Payload encoding: hex (default) or base64 (more compact for large reads)"},
                    @"include_hexdump": @{@"type": @"boolean", @"description": @"Include formatted ASCII hexdump (default true for <=4KB hex reads, false otherwise; capped at 16KB)"},
                },
                @"required": @[@"address"],
            },
        },
        @{
            @"name": @"read_memory_batch",
            @"description": @"Batch-read up to 16 memory descriptors ({address, size}, total <= 64 KiB) in one round-trip. Unreadable entries fail individually without aborting remaining ranges.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"ranges": @{
                        @"type": @"array",
                        @"minItems": @1,
                        @"maxItems": @16,
                        @"items": @{
                            @"type": @"object",
                            @"required": @[@"address", @"size"],
                            @"properties": @{
                                @"address": @{@"type": @"string", @"description": @"In-process hex address"},
                                @"size": @{@"type": @"integer", @"minimum": @1, @"maximum": @65536},
                            },
                        },
                    },
                    @"encoding": @{@"type": @"string", @"enum": @[@"base64", @"hex"], @"description": @"Payload encoding (default base64)"},
                },
                @"required": @[@"ranges"],
            },
        },
        @{
            @"name": @"search_memory",
            @"description": @"Scan [address, address+length) for a byte pattern or string. Skips unmapped pages. Returns hit addresses, and optional surrounding hex/ASCII context when context_bytes > 0.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"address": @{@"type": @"string", @"description": @"Start address (e.g. an image load_address)"},
                    @"length": @{@"type": @"number", @"description": @"Bytes to scan (capped at 256MB)"},
                    @"string": @{@"type": @"string", @"description": @"UTF-8 string to find (alternative to pattern)"},
                    @"pattern": @{@"type": @"string", @"description": @"Hex byte pattern to find, e.g. \"deadbeef\""},
                    @"context_bytes": @{@"type": @"number", @"description": @"Optional bytes of surrounding hex/ASCII context per hit (0..128, default 0)"},
                },
                @"required": @[@"address", @"length"],
            },
        },
        @{
            @"name": @"list_images",
            @"description": @"List loaded images that have imports and their dyld index — use this only to get a valid image_index for list_imports. Images with no imports are intentionally omitted; use list_loaded_images for the complete process map.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"query": @{@"type": @"string", @"description": @"Optional substring filter on image name"},
                },
            },
        },
        @{
            @"name": @"list_loaded_images",
            @"description": @"Complete dyld image map without import-table filtering. Supports scope (all|app|external|system), query/path substring filters, include_system, and offset/limit paging (returns has_more and next_offset). Tip: pass scope='app' or include_system=false to avoid hundreds of system dyld shared-cache images.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"scope": @{@"type": @"string", @"enum": @[@"all", @"app", @"external", @"system"], @"description": @"Filter by image scope (overrides include_system when not 'all')"},
                    @"query": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter on image name or full path"},
                    @"path": @{@"type": @"string", @"description": @"Optional case-insensitive substring filter on full image path"},
                    @"include_system": @{@"type": @"boolean", @"description": @"Include system/shared-cache images when scope is omitted or 'all' (default true)"},
                    @"offset": @{@"type": @"integer", @"minimum": @0, @"description": @"Paging offset (default 0; follow next_offset while has_more=true)"},
                    @"limit": @{@"type": @"integer", @"minimum": @1, @"maximum": @500, @"description": @"Max images returned per page (default 200, max 500)"},
                },
            },
        },
        @{
            @"name": @"list_imports",
            @"description": @"List the imported (undefined) symbols of a loaded image — the fishhook-rebindable candidates. Pass image_index (from list_images) or image (name substring), with optional query and offset/limit paging.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"image_index": @{@"type": @"number", @"description": @"Image index from list_images (NOT get_macho_info — different index space)"},
                    @"image": @{@"type": @"string", @"description": @"Optional image name or substring alternative to image_index"},
                    @"query": @{@"type": @"string", @"description": @"Optional substring filter"},
                    @"offset": @{@"type": @"integer", @"minimum": @0, @"description": @"Paging offset (default 0; follow next_offset while has_more=true)"},
                    @"limit": @{@"type": @"number", @"description": @"Max symbols returned per page (default 500, max 5000)"},
                },
            },
        },
        @{
            @"name": @"get_macho_info",
            @"description": @"List loaded Mach-O images in the app bundle with load address and FairPlay encryption status.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"find_xrefs",
            @"description": @"Find who calls a symbol/address: scan an image's __TEXT,__text for direct `bl` calls to the target. Resolves import stubs to the real symbol via the runtime-bound GOT + dladdr. tier-1 only: direct BL (no BLR/BR indirect calls, no string/selector refs, no CFG). Give 'symbol' (resolved via dlsym) or 'address'.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"symbol": @{@"type": @"string", @"description": @"Target symbol name, e.g. \"CCCrypt\" (no leading underscore). Resolved via dlsym."},
                    @"address": @{@"type": @"string", @"description": @"Target runtime address (alternative to symbol), e.g. \"0x1a2345678\""},
                    @"image": @{@"type": @"string", @"description": @"Image name substring to scan (default: main executable)"},
                    @"max_results": @{@"type": @"number", @"description": @"Max call sites returned (default 256, max 2000)"},
                    @"scan_offset": @{@"type": @"number", @"description": @"Byte offset into __text (default 0; use scan.next_scan_offset to continue large images)"},
                    @"scan_size": @{@"type": @"number", @"description": @"Bytes to scan in this page (default 8MB, max 48MB; refused when host memory is low)"},
                },
            },
        },
        @{
            @"name": @"find_string_refs",
            @"description": @"Find who references a string: scan an image's __TEXT,__text for ADRP+ADD (direct) / ADRP+LDR-slot (indirect) address recovery landing in a string section (__cstring / __objc_methname / __objc_classname / __objc_methtype). tier-2A: local-window backtrack only (no cross-block/func dataflow). Give 'string' (substring match) or 'address' (exact string address).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"string": @{@"type": @"string", @"description": @"Substring to match against string contents, e.g. \"AES\""},
                    @"address": @{@"type": @"string", @"description": @"Exact string runtime address (alternative to string)"},
                    @"image": @{@"type": @"string", @"description": @"Image name substring to scan (default: main executable)"},
                    @"max_results": @{@"type": @"number", @"description": @"Max ref sites returned (default 256, max 2000)"},
                    @"scan_offset": @{@"type": @"number", @"description": @"Byte offset into __text (default 0; use scan.next_scan_offset to continue)"},
                    @"scan_size": @{@"type": @"number", @"description": @"Bytes to scan in this page (default 8MB, max 48MB; refused when host memory is low)"},
                },
            },
        },
        @{
            @"name": @"find_selector_refs",
            @"description": @"Find who sends an ObjC selector: scan __TEXT,__text for objc_msgSend call sites using the given selector. Two paths: classic (adrp+ldr x1,[__objc_selrefs] then blr/bl objc_msgSend, tracked via an x1 state machine) and modern __objc_stubs (bl objc_msgSend$sel). Only reports actual call sites (not bare selref loads); doesn't recover the receiver. tier-2B.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"selector": @{@"type": @"string", @"description": @"Selector, e.g. \"dataWithBytes:length:\""},
                    @"match": @{@"type": @"string", @"enum": @[@"exact", @"contains", @"prefix"], @"description": @"Match mode (default exact)"},
                    @"image": @{@"type": @"string", @"description": @"Image name substring to scan (default: main executable)"},
                    @"max_results": @{@"type": @"number", @"description": @"Max call sites returned (default 256, max 2000)"},
                    @"scan_offset": @{@"type": @"number", @"description": @"Byte offset into __text (default 0; use scan.next_scan_offset to continue)"},
                    @"scan_size": @{@"type": @"number", @"description": @"Bytes to scan in this page (default 8MB, max 48MB; refused when host memory is low)"},
                },
                @"required": @[@"selector"],
            },
        },
        @{
            @"name": @"find_function_refs",
            @"description": @"Internal call graph: direct BL edges between functions in the same image's __text. Give 'target' (a function address) and 'direction' (callers = who calls it, callees = what it calls, both). Only direct BL to in-__text targets (import stubs / objc_stubs are excluded). BL targets that land mid-function keep target_addr + to_func_start + to_func_offset (not assumed to be an entry). tier-3A: no BLR/BR/switch/CFG.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"target": @{@"type": @"string", @"description": @"Function address, e.g. \"0x100012340\" (from a from_func_start/to_func_start of another tool)"},
                    @"direction": @{@"type": @"string", @"enum": @[@"callers", @"callees", @"both"], @"description": @"callers (default) / callees / both"},
                    @"image": @{@"type": @"string", @"description": @"Image name substring to scan (default: main executable)"},
                    @"max_results": @{@"type": @"number", @"description": @"Max edges returned (default 256, max 2000)"},
                    @"scan_offset": @{@"type": @"number", @"description": @"Byte offset into __text (default 0; use scan.next_scan_offset to continue)"},
                    @"scan_size": @{@"type": @"number", @"description": @"Bytes to scan in this page (default 8MB, max 48MB; refused when host memory is low)"},
                },
                @"required": @[@"target"],
            },
        },
        @{
            @"name": @"list_functions",
            @"description": @"List an image's functions from LC_FUNCTION_STARTS: name (dladdr symbol or sub_<addr>), start, vmaddr (stable ID), size (approx = next start - this start). Supports name substring 'query' and offset/limit paging. The inventory backing the other xref tools.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"image": @{@"type": @"string", @"description": @"Image name substring (default: main executable)"},
                    @"query": @{@"type": @"string", @"description": @"Optional substring filter on function name"},
                    @"offset": @{@"type": @"number", @"description": @"Paging offset into the filtered list (default 0)"},
                    @"limit": @{@"type": @"number", @"description": @"Max functions returned (default 200, max 2000)"},
                },
            },
        },
        // ---- 取证: 读 ----
        @{
            @"name": @"get_stats",
            @"description": @"Forensic overview: retained in-memory DHLogStore event counts per category (byCategory includes both built-in crypto/net/file hooks and dynamic hooks — dynamic hooks record into 'other' — and is distinct from list_hooks per-slot hit counters), capture toggles, host process info, hook health, on-disk log bytes, noise counts.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"list_keychain_items",
            @"description": @"Enumerate the Keychain items this host process can currently read (inherits the app entitlements/access groups). Read-only; returns class/service/account/access-group plus stored data (genp/inet, capped at 16KB per item, base64). Complements the 'keychain' hook events, which record individual SecItem* calls the app makes.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"limit": @{@"type": @"number", @"description": @"Max items returned (default 200, max 500)"},
                },
            },
        },
        @{
            @"name": @"query_events",
            @"description": @"Search captured runtime events (crypto/file/system) — the core forensic feed. Returns summaries newest-first. Use get_event for a full record.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"category": @{@"type": @"string", @"enum": @[@"all", @"digest", @"hmac", @"sym", @"asym", @"file", @"sys", @"net", @"keychain", @"other"], @"description": @"Filter by category (default all). 'net'=network, 'keychain'=Keychain items."},
                    @"query": @{@"type": @"string", @"description": @"Keyword filter (algorithm/path/preview)"},
                    @"min_size": @{@"type": @"number", @"description": @"Min input bytes"},
                    @"max_size": @{@"type": @"number", @"description": @"Max input bytes (0 = no cap)"},
                    @"since_seq": @{@"type": @"number", @"description": @"Only events with seq > this (incremental polling; alias: after)"},
                    @"after": @{@"type": @"number", @"description": @"Alias of since_seq: only events with seq > this"},
                    @"before_seq": @{@"type": @"number", @"description": @"Only events with seq < this (page older events using next_before_seq; alias: before)"},
                    @"before": @{@"type": @"number", @"description": @"Alias of before_seq: only events with seq < this"},
                    @"offset": @{@"type": @"number", @"description": @"Skip the first N matching newest-first events (default 0)"},
                    @"output_hex": @{@"type": @"string", @"description": @"Exact output match (case-insensitive hex). Decode a header/token to hex and find which crypto op produced it."},
                    @"output_hex_prefix": @{@"type": @"string", @"description": @"Output hex prefix match (e.g. MD5 s= first 8 chars)"},
                    @"output_len": @{@"type": @"number", @"description": @"Exact output byte length (e.g. 32 for SHA256/AES block)"},
                    @"thread_id": @{@"type": @"number", @"description": @"Only events on this thread"},
                    @"since_ts_ms": @{@"type": @"number", @"description": @"Only events with timestampMs >= this"},
                    @"until_ts_ms": @{@"type": @"number", @"description": @"Only events with timestampMs <= this"},
                    @"stack_contains": @{@"type": @"string", @"description": @"Only events whose call stack contains this substring (e.g. an address/module)"},
                    @"fields": @{@"type": @"array", @"maxItems": @32, @"items": @{@"type": @"string"}, @"description": @"Optional field projection per event summary, e.g. [\"seq\",\"categoryName\",\"algorithm\",\"operation\",\"outputHexPreview\",\"inLen\",\"outLen\"]"},
                    @"detail_max_bytes": @{@"type": @"integer", @"minimum": @0, @"maximum": @65536, @"description": @"Truncate each event's detail field to at most N chars (0 clears detail; useful for net events with large headers)"},
                    @"limit": @{@"type": @"number", @"description": @"Max results (default 100, max 1000)"},
                },
            },
        },
        @{
            @"name": @"wait_events",
            @"description": @"Block on the server until a matching event arrives or the timeout expires, then return once. This is the replacement for client-side polling loops: no repeated round trips, no missed hits between polls, no stale events. Returns timeout:true with an empty list on expiry (that is a normal result, not an error). Two cursors come back: next_seq = highest seq RETURNED (safe to feed back as since_seq when you keep the same filter), scanned_seq = highest seq EXAMINED including filtered-out events (use it only when you do not need the gap — feeding it back after changing operation/query can skip events only the new filter would match).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"category": @{@"type": @"string", @"enum": @[@"all", @"digest", @"hmac", @"sym", @"asym", @"file", @"sys", @"net", @"keychain", @"other"], @"description": @"Filter by category (default all)"},
                    @"query": @{@"type": @"string", @"description": @"Keyword filter (algorithm/path/preview)"},
                    @"operation": @{@"type": @"string", @"description": @"Exact operation/label match, e.g. the label you gave hook_inline"},
                    @"min_size": @{@"type": @"number", @"description": @"Min input bytes"},
                    @"max_size": @{@"type": @"number", @"description": @"Max input bytes (0 = no cap)"},
                    @"since_seq": @{@"type": @"number", @"description": @"Wait for events with seq > this. Omit (or 0) to use the current newest seq — i.e. only wait for events produced AFTER this call"},
                    @"output_hex": @{@"type": @"string", @"description": @"Exact output match (case-insensitive hex)"},
                    @"output_hex_prefix": @{@"type": @"string", @"description": @"Output hex prefix match"},
                    @"output_len": @{@"type": @"number", @"description": @"Exact output byte length"},
                    @"thread_id": @{@"type": @"number", @"description": @"Only events on this thread"},
                    @"stack_contains": @{@"type": @"string", @"description": @"Only events whose call stack contains this substring"},
                    @"limit": @{@"type": @"number", @"description": @"Max results to return once matched (default 20, max 200)"},
                    @"timeout_ms": @{@"type": @"number", @"minimum":@0, @"maximum":@12000, @"description": @"How long to wait (default 5000, max 12000). Returns as soon as something matches. Capped below the idh-cli client timeout (15s) on purpose"},
                },
            },
        },
        @{
            @"name": @"agent_ping",
            @"description": @"Cheapest possible liveness probe. Answers only 'is the engine still responsive' and returns rtt_ms. Use it FIRST when a call hangs or the connection drops, to tell 'target crashed' apart from 'this command is just slow' — those two look identical to an HTTP client.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{},
            },
        },
        @{
            @"name": @"correlate_request",
            @"description": @"Anchor on a captured network request (net_seq) and correlate crypto/keychain/net events within window_ms. Always runs reverse-matching across ALL events in the window and returns compact summary counts (top 20 category/algorithm pairs) alongside bounded events (default limit 100). Use only_matched=true, dedupe=true, group_by, limit, or fields to keep large windows compact.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"net_seq": @{@"type": @"number", @"description": @"seq of the anchor network event (from query_events category=net)"},
                    @"window_ms": @{@"type": @"number", @"description": @"Time window around the anchor (default 300)"},
                    @"include": @{@"type": @"array", @"items": @{@"type": @"string"}, @"description": @"Categories to include, e.g. [\"digest\",\"hmac\",\"sym\",\"keychain\",\"net\"] (default all)"},
                    @"same_thread_only": @{@"type": @"boolean", @"description": @"Only events on the anchor's thread (default false)"},
                    @"match_header": @{@"type": @"string", @"description": @"Restrict reverse-match to one request header (e.g. \"X-Validator\"); default scans all base64 headers"},
                    @"limit": @{@"type": @"integer", @"minimum": @0, @"maximum": @1000, @"description": @"Max events returned in events[] (default 100, max 1000; 0 returns summary + matches only)"},
                    @"only_matched": @{@"type": @"boolean", @"description": @"Only include events whose seq appears in match.matches (default false)"},
                    @"dedupe": @{@"type": @"boolean", @"description": @"Deduplicate identical (category, algorithm, outLen, outputHexPreview) events and add repeatCount (default false)"},
                    @"group_by": @{@"type": @"string", @"enum": @[@"none", @"algorithm", @"category"], @"description": @"Optional grouped breakdown in groups[] (default none)"},
                    @"fields": @{@"type": @"array", @"maxItems": @32, @"items": @{@"type": @"string"}, @"description": @"Optional field projection for events[], e.g. [\"seq\",\"category\",\"deltaMs\",\"algorithm\",\"outputHexPreview\"]"},
                },
                @"required": @[@"net_seq"],
            },
        },
        @{
            @"name": @"get_event",
            @"description": @"Full detail of one captured event by seq: algorithm, key, IV, plaintext, ciphertext (hex + utf8 + hexdump), and the app-level call stack — both as text (callStack) and structured frames (callStackFrames: [{index,image,address,symbol,offset}]) you can feed straight into disassemble_function / symbolicate.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"seq": @{@"type": @"number", @"description": @"Event sequence number (from query_events)"}},
                @"required": @[@"seq"],
            },
        },
        @{
            @"name": @"export_events",
            @"description": @"Export retained full events as upper-bound-stable, paged JSON for offline analysis. Results are seq-ascending. Reuse cursor.snapshot_until_seq as until_seq and cursor.next_after_seq as after_seq until has_more=false. Blob content is capped per field (default 64KB, max 1MB) and marked with <field>Truncated; hexdumps are off by default to avoid duplicating hex data. The response contains highly sensitive keys/plaintext/tokens and must be handled accordingly.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"category": @{@"type": @"string", @"enum": @[@"all", @"digest", @"hmac", @"sym", @"asym", @"file", @"sys", @"net", @"keychain", @"other"], @"description": @"Filter by category (default all)"},
                    @"query": @{@"type": @"string", @"description": @"Keyword filter (algorithm/path/content)"},
                    @"after_seq": @{@"type": @"number", @"description": @"Exclusive paging cursor (default 0)"},
                    @"until_seq": @{@"type": @"number", @"description": @"Inclusive stable snapshot upper bound; reuse cursor.snapshot_until_seq on later pages"},
                    @"limit": @{@"type": @"number", @"description": @"Full records per page (default 25, max 100)"},
                    @"max_blob_bytes": @{@"type": @"number", @"description": @"Max bytes encoded from each key/iv/input/output field (default 65536, max 1048576; 0 omits blob content but preserves lengths)"},
                    @"include_dumps": @{@"type": @"boolean", @"description": @"Include human-readable hexdumps in addition to hex (default false)"},
                    @"min_size": @{@"type": @"number", @"description": @"Min input bytes"},
                    @"max_size": @{@"type": @"number", @"description": @"Max input bytes (0 = no cap)"},
                    @"output_hex": @{@"type": @"string", @"description": @"Exact output hex match"},
                    @"output_hex_prefix": @{@"type": @"string", @"description": @"Output hex prefix match"},
                    @"output_len": @{@"type": @"number", @"description": @"Exact output byte length"},
                    @"thread_id": @{@"type": @"number", @"description": @"Only events on this thread"},
                    @"since_ts_ms": @{@"type": @"number", @"description": @"Only events with timestampMs >= this"},
                    @"until_ts_ms": @{@"type": @"number", @"description": @"Only events with timestampMs <= this"},
                    @"stack_contains": @{@"type": @"string", @"description": @"Only events whose call stack contains this substring"},
                },
            },
        },
        @{
            @"name": @"query_noise",
            @"description": @"List noise-filtered events (high-frequency calls diverted from the main feed).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"board": @{@"type": @"string", @"enum": @[@"crypto", @"sys"], @"description": @"Noise board (default crypto)"},
                    @"query": @{@"type": @"string", @"description": @"Keyword filter"},
                    @"limit": @{@"type": @"number", @"description": @"Max results (default 100)"},
                },
            },
        },
        @{
            @"name": @"list_files",
            @"description": @"List sandbox files/dirs under the host app's Documents/Library/tmp (empty path = the three roots).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"path": @{@"type": @"string", @"description": @"Relative sandbox path (empty for roots)"}},
            },
        },
        @{
            @"name": @"read_file",
            @"description": @"Read a sandbox file (Documents/Library/tmp) or read-only bundle Info.plist. Supports auto text/plist/hexdump preview or exact raw chunks via encoding='base64'|'hex' with offset/limit (up to 1MB per base64 chunk / 512KB hex; follow next_offset for larger files such as objc_export_data or spill_to_file outputs).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"path": @{@"type": @"string", @"description": @"Relative sandbox file path (Documents/Library/tmp) or 'Info.plist'"},
                    @"offset": @{@"type": @"integer", @"minimum": @0, @"description": @"Byte offset to start reading from (default 0)"},
                    @"limit": @{@"type": @"integer", @"minimum": @1, @"maximum": @1048576, @"description": @"Max bytes to read (default 4096 for auto, 262144 for base64/hex; max 1048576 base64 / 524288 hex or auto)"},
                    @"encoding": @{@"type": @"string", @"enum": @[@"auto", @"base64", @"hex"], @"description": @"Output format: auto (default text/plist/hexdump), base64, or hex"},
                },
                @"required": @[@"path"],
            },
        },
        @{
            @"name": @"dump_status",
            @"description": @"List dumpable (in-memory, App-bundle) Mach-O images with encryption status, plus current unpacking task state.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        // ---- 取证: 控制 (有副作用) ----

        @{
            @"name": @"set_pause",
            @"description": @"Pause/resume event recording, globally or for one category.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"paused": @{@"type": @"boolean", @"description": @"true to pause, false to resume"},
                    @"category": @{@"type": @"string", @"description": @"Category to target, or 'all' (default all)"},
                },
                @"required": @[@"paused"],
            },
        },
        @{
            @"name": @"clear_events",
            @"description": @"Clear in-memory captured events (destructive). On-disk log is untouched and still downloadable.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"category": @{@"type": @"string", @"description": @"Category to clear, or 'all' (default all)"}},
            },
        },
        @{
            @"name": @"start_dump",
            @"description": @"Trigger on-device unpacking (decrypt loaded images). Async — poll dump_status for progress and artifacts.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"mode": @{@"type": @"string", @"enum": @[@"bin", @"ipa"], @"description": @"'bin' = decrypted binaries zip; 'ipa' = re-signable IPA (default bin)"}},
            },
        },
        // ---- 配置面: 改机 / 噪声规则 / 日志配置 / 审查日志 ----




        @{
            @"name": @"clear_noise",
            @"description": @"Clear a noise board's in-memory events (on-disk untouched).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"board": @{@"type": @"string", @"enum": @[@"crypto", @"sys"]}},
            },
        },


        @{
            @"name": @"get_diag",
            @"description": @"Get the diagnostic/audit log timeline (hook health, persistence, service events) and the list of symbols that failed to hook. Omit board for all boards.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"board": @{@"type": @"string", @"enum": @[@"all", @"general", @"crypto", @"file", @"sys", @"dump"], @"description": @"Diag board (default all)"}},
            },
        },
        @{
            @"name": @"get_capture_coverage",
            @"description": @"抓包/加密覆盖自检: 逐层检查本进程导入表与实时命中计数, 报告各 hook 层可用性与实际命中量, 自动探测 Cronet/QUIC/gRPC/静态链接 BoringSSL 等自研网络栈并给出替代定位建议。",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"get_webkit_probe",
            @"description": @"Read the explicit process-lifetime WKWebView JS task. Default disabled, never persisted or restored from local preferences. When enabled, newly created WKWebViews get a document-start script that reports fetch/XHR/WebSocket/sendBeacon to the host event feed as algorithm WEBKIT-PROBE.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"set_webkit_probe",
            @"description": @"Configure the explicit process-lifetime WKWebView JS task; never saves App settings. Requires exact process_generation and all four config fields. Only newly created WKWebViews get scripts; disable stops host reports; recreate WebViews to remove scripts. Domain allow/deny entries match hostname or subdomains. redact=true replaces Cookie/Authorization/token-like header values.",
            @"inputSchema": @{
                @"type": @"object",@"additionalProperties":@NO,@"required":@[@"process_generation",@"enabled",@"redact",@"allow",@"deny"],
                @"properties": @{
                    @"process_generation":@{@"type":@"string"},
                    @"enabled": @{@"type": @"boolean", @"description": @"Enable document-start JS probe"},
                    @"redact":  @{@"type": @"boolean", @"description": @"Redact sensitive header values (default true)"},
                    @"allow":   @{@"type": @"array", @"maxItems":@16,@"uniqueItems":@YES, @"items": @{@"type": @"string",@"minLength":@1,@"maxLength":@253}, @"description": @"Optional allowlist of hostnames; empty means all"},
                    @"deny":    @{@"type": @"array", @"maxItems":@16,@"uniqueItems":@YES, @"items": @{@"type": @"string",@"minLength":@1,@"maxLength":@253}, @"description": @"Optional denylist of hostnames"},
                },
            },
        },
        // ===== 动态 hook (一期: record-only) — 能力见 get_capabilities.capabilities =====
        @{
            @"name": @"hook_import",
            @"description": @"Install a record-only hook on an imported C symbol via fishhook (GOT rebind). On each call it snapshots arg registers x0-x8 + backtrace, records an event (category 'other', algorithm 'import-hook'), then transparently forwards to the original. Only works for symbols that appear in some image's import table (check with list_imports); statically-linked symbols cannot be rebound. When standard crypto hooks miss, enumerate pointer+length imports (mlock/memcpy/read/send/getrandom) and use capture_memory to copy the buffer at call time; a later read_memory is usually too late because the buffer may already be freed or reused. Observe-only — does not alter behavior.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"symbol": @{@"type": @"string", @"description": @"Imported symbol name, no leading underscore, e.g. \"SSL_write\""},
                    @"label":  @{@"type": @"string", @"description": @"Optional note appended to the event name"},
                    @"describe_args": @{@"type": @"boolean", @"description": @"true 时尝试把前 4 个参数里「像可打印 C 字符串」的读出来(如 getaddrinfo 的域名、dlopen 的路径); 默认 false",},
                    @"describe_max_bytes": @{@"type": @"number", @"description": @"describe_args 预览字节上限 (1..16384, 默认 1024; 别名 preview_bytes)"},
                    @"preview_bytes": @{@"type": @"number", @"description": @"describe_max_bytes 别名 (1..16384, 默认 1024)"},
                    @"describe_depth": @{@"type": @"number", @"description": @"describe_args 展开容器递归深度 (0..3, 默认 1)"},
                    @"capture_return": @{@"type": @"boolean", @"description": @"true 时记录该函数返回值（post 路径）。leave 事件 payload.returnValue 示例：{\"value\":\"0x1\",\"type\":\"Q\",\"requested\":true,\"available\":true}（ObjC 对象额外附 \"object\":{...}）。默认 false"},
                    @"capture_after": @{@"type": @"boolean", @"description": @"true 时把 capture_memory 的 ptr_arg 当成「调用之后才写好的输出缓冲」读（CCHmac 的 digest 出参、CCCrypt 的密文出参）。必须配 capture_memory 指定 ptr_arg；会自动启用返回值记录（post 路径）。默认 false"},
                    @"capture_multi": @{@"type": @"string", @"description": @"多窗口抓取: 一次 hook 同时记录多个寄存器指向的内存, 换寄存器不必重启进程（最多 9 个窗口）。语法 \"x0:64,x22:128\"，支持寄存器 x0-x28（禁止 x29/x30），:N 为字节数（1..65536），省略则用 capture_max_bytes。完整结果在 get_event 的 payload.memory[]（含 hex + asciiPreview/utf8Preview）。默认关闭"},
                    @"capture_ret_multi": @{@"type": @"string", @"description": @"返回值寄存器的多窗口(仅 post 路径，仅支持 x0/x1)。语法 \"x0:64,x1:32\"。结果在 payload.memory[]（含 hex + asciiPreview/utf8Preview）。"},
                    @"capture_memory": @{
                        @"type": @"object",
                        @"description": @"命中瞬间按寄存器参数抓一段内存到事件 input(hex/utf8)。事件 detail 与 eventContext 会回显 captureLogicalLength/captureCapturedLength/captureTruncated。ptr_arg 是 x 寄存器索引(0..8), len_arg 指定长度寄存器(-1=固定抓 max_bytes), max_bytes 默认 256 上限 65536（大载荷建议显式 opt-in 或配合 spill_to_file）。已安装槽位可用 update_slot + capture_memory.max_bytes 原地热调上限。",
                        @"properties": @{
                            @"ptr_arg":   @{@"type": @"number", @"description": @"指针参数所在 x 寄存器索引 0..8; 默认 0"},
                            @"len_arg":   @{@"type": @"number", @"description": @"长度参数所在 x 寄存器索引 0..8; -1 表示用 max_bytes 固定长度; 默认 -1"},
                            @"max_bytes": @{@"type": @"number", @"minimum": @1, @"maximum": @65536, @"description": @"单次最多拷贝字节数 1..65536; 默认 256"},
                        },
                    },
                },
                @"required": @[@"symbol"],
            },
        },
        @{
            @"name": @"hook_method",
            @"description": @"Install a record-only hook on an Objective-C method via method_setImplementation swizzle. On each call it snapshots self (x0), _cmd/SEL (x1), and arg registers, records an event (category 'other', algorithm 'objc-hook'), then forwards to the original IMP. Observe-only. unhook {hard:true} restores the original IMP and retires the slot; reinstalling the same Method after hard unhook reuses that retired slot when its IMP is still the original.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"class":       @{@"type": @"string", @"description": @"ObjC class name, e.g. \"NSURLSession\""},
                    @"selector":    @{@"type": @"string", @"description": @"Selector, e.g. \"dataTaskWithRequest:completionHandler:\""},
                    @"classMethod": @{@"type": @"boolean", @"description": @"true for a class (+) method; default false (instance -)"},
                    @"label":       @{@"type": @"string", @"description": @"Optional label appended to the hook name for list_hooks/query_events"},
                    @"describe_args": @{@"type": @"boolean", @"description": @"true 时反引用前几个参数内容(NSData→hex+bytes_address / NSString→文本 / NSArray & NSDictionary 有界展开); 默认 false",},
                    @"describe_max_bytes": @{@"type": @"number", @"description": @"describe_args 对 NSData/NSString 的预览字节上限 (1..16384, 默认 1024; 别名 preview_bytes)"},
                    @"preview_bytes": @{@"type": @"number", @"description": @"describe_max_bytes 别名 (1..16384, 默认 1024)"},
                    @"describe_depth": @{@"type": @"number", @"description": @"describe_args 展开 NSArray/NSDictionary 容器的递归深度 (0..3, 默认 1)"},
                    @"capture_return": @{@"type": @"boolean", @"description": @"true 时记录该函数返回值（post 路径）。leave 事件 payload.returnValue 示例：{\"value\":\"0x1\",\"type\":\"Q\",\"requested\":true,\"available\":true}（ObjC 对象额外附 \"object\":{...}）。默认 false"},
                    @"capture_after": @{@"type": @"boolean", @"description": @"true 时把 capture_memory 的 ptr_arg 当成「调用之后才写好的输出缓冲」读（CCHmac 的 digest 出参、CCCrypt 的密文出参）。必须配 capture_memory 指定 ptr_arg；会自动启用返回值记录（post 路径）。默认 false"},
                    @"capture_multi": @{@"type": @"string", @"description": @"多窗口抓取: 一次 hook 同时记录多个寄存器指向的内存, 换寄存器不必重启进程（最多 9 个窗口）。语法 \"x0:64,x22:128\"，支持寄存器 x0-x28（禁止 x29/x30），:N 为字节数（1..65536），省略则用 capture_max_bytes。完整结果在 get_event 的 payload.memory[]（含 hex + asciiPreview/utf8Preview）。默认关闭"},
                    @"capture_ret_multi": @{@"type": @"string", @"description": @"返回值寄存器的多窗口(仅 post 路径，仅支持 x0/x1)。语法 \"x0:64,x1:32\"。结果在 payload.memory[]（含 hex + asciiPreview/utf8Preview）。"},
                    @"capture_memory": @{
                        @"type": @"object",
                        @"description": @"命中瞬间按 x 寄存器参数抓一段内存到事件 input（x0=self, x1=_cmd, x2..=参数）。事件 detail 与 eventContext 会回显 captureLogicalLength/captureTruncated；已安装槽位可用 update_slot + capture_memory.max_bytes 原地热调。",
                        @"properties": @{
                            @"ptr_arg":   @{@"type": @"number", @"description": @"指针参数所在 x 寄存器索引 0..8; 默认 0"},
                            @"len_arg":   @{@"type": @"number", @"description": @"长度参数所在 x 寄存器索引 0..8; -1 表示用 max_bytes 固定长度; 默认 -1"},
                            @"max_bytes": @{@"type": @"number", @"minimum": @1, @"maximum": @65536, @"description": @"单次最多拷贝字节数 1..65536; 默认 256"},
                        },
                    },
                },
                @"required": @[@"class", @"selector"],
            },
        },
        @{
            @"name": @"hook_inline",
            @"description": @"Install a record-only inline hook (Dobby backend) on ANY native function: module+symbol or an absolute code address. Unlike hook_import (GOT) this also works for statically linked functions and direct calls inside a module. On each hit it snapshots x0-x8 + call stack, then tail-calls the original function's trampoline, so the original return value and behavior are preserved (entry observation only). Events land in category 'other' as algorithm 'inline-hook'. unhook defaults to soft stop; unhook {hard:true} restores the original entry bytes via DobbyCodePatch and retires the slot (Dobby trampoline is kept to avoid in-flight use-after-free). Available in the arm64 jailbreak build; arm64e slice refuses instead of silently falling back.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"module":  @{@"type": @"string", @"description": @"Loaded image name/path (alias: image), e.g. \"libsystem_kernel.dylib\"; omit for main executable when using rva/vmaddr"},
                    @"image":   @{@"type": @"string", @"description": @"Alias for module; combine with rva or vmaddr to survive ASLR across app restarts"},
                    @"symbol":  @{@"type": @"string", @"description": @"Exported symbol name, e.g. \"getpid\" or \"_ZN...\""},
                    @"addr":    @{@"type": @"string", @"description": @"Absolute executable address (hex string like \"0x1004a2b30\" or number); validated against app bundle, stubs, and function starts"},
                    @"rva":     @{@"type": @"string", @"description": @"Offset from image load_address (hex or number); ASLR-safe across app restarts"},
                    @"vmaddr":  @{@"type": @"string", @"description": @"Unslid Mach-O vmaddr (hex or number); ASLR-safe across app restarts (recommended over raw addr)"},
                    @"expected_symbol": @{@"type": @"string", @"description": @"Optional ASLR guard: hard-refuse install if resolved symbol at target does not match expected_symbol"},
                    @"expected_vmaddr": @{@"type": @"string", @"description": @"Optional ASLR guard: hard-refuse install if target's unslid vmaddr does not match expected_vmaddr"},
                    @"image_uuid": @{@"type": @"string", @"description": @"Optional ASLR/build guard: hard-refuse install if resolved image LC_UUID does not match image_uuid"},
                    @"allow_mid_function": @{@"type": @"boolean", @"description": @"Allow patching inside a function body (default false). Still pre-checked via Capstone and hard-refused if the overwritten 16B contains PC-relative/branch instructions or is jumped into by intra-function branches."},
                    @"allow_vmp_hazard": @{@"type": @"boolean", @"description": @"Override pre-flight guard for ARM64 x30-relative inline jump-table VMP dispatchers (default false; unsafe to inline-patch/QBDI-trace)."},
                    @"allow_external_image": @{@"type": @"boolean", @"description": @"Explicitly allow raw addr outside the target app bundle (default false; required when targeting dyld shared-cache/libsystem functions by raw addr)"},
                    @"allow_stub": @{@"type": @"boolean", @"description": @"Deprecated: Mach-O import/ObjC stubs (__stubs/__auth_stubs/__objc_stubs) are always hard-refused before slot allocation because a 16-byte patch corrupts adjacent 12-byte stubs; use hook_import or stub_target instead"},
                    @"label":   @{@"type": @"string", @"description": @"Display name for list_hooks"},
                    @"describe_args": @{@"type": @"boolean", @"description": @"true 时把前几个参数里像可打印 C 字符串的内容记进事件（与 hook_import 一致）；默认 false",},
                    @"describe_max_bytes": @{@"type": @"number", @"description": @"describe_args 预览字节上限 (1..16384, 默认 1024; 别名 preview_bytes)"},
                    @"preview_bytes": @{@"type": @"number", @"description": @"describe_max_bytes 别名 (1..16384, 默认 1024)"},
                    @"describe_depth": @{@"type": @"number", @"description": @"describe_args 展开容器递归深度 (0..3, 默认 1)"},
                    @"capture_return": @{@"type": @"boolean", @"description": @"true 时记录该函数返回值（post 路径）。leave 事件 payload.returnValue 示例：{\"value\":\"0x1\",\"type\":\"Q\",\"requested\":true,\"available\":true}（ObjC 对象额外附 \"object\":{...}）。默认 false"},
                    @"capture_after": @{@"type": @"boolean", @"description": @"true 时把 capture_memory 的 ptr_arg 当成「调用之后才写好的输出缓冲」读（CCHmac 的 digest 出参、CCCrypt 的密文出参）。必须配 capture_memory 指定 ptr_arg；会自动启用返回值记录（post 路径）。默认 false"},
                    @"capture_multi": @{@"type": @"string", @"description": @"多窗口抓取: 一次 hook 同时记录多个寄存器指向的内存, 换寄存器不必重启进程（最多 9 个窗口）。语法 \"x0:64,x22:128\"，支持寄存器 x0-x28（禁止 x29/x30），:N 为字节数（1..65536），省略则用 capture_max_bytes。完整结果在 get_event 的 payload.memory[]（含 hex + asciiPreview/utf8Preview）。默认关闭"},
                    @"capture_ret_multi": @{@"type": @"string", @"description": @"返回值寄存器的多窗口(仅 post 路径，仅支持 x0/x1)。语法 \"x0:64,x1:32\"。结果在 payload.memory[]（含 hex + asciiPreview/utf8Preview）。"},
                    @"capture_memory": @{
                        @"type": @"object",
                        @"description": @"命中瞬间按 x 寄存器参数抓一段内存到事件 input（x0..x8）。事件 detail 与 eventContext 会回显 captureLogicalLength/captureCapturedLength/captureTruncated；已安装槽位可用 update_slot + capture_memory.max_bytes 原地热调上限（1..65536，默认 256）。",
                        @"properties": @{
                            @"ptr_arg":   @{@"type": @"number", @"description": @"指针参数所在 x 寄存器索引 0..8；默认 0"},
                            @"len_arg":   @{@"type": @"number", @"description": @"长度参数所在 x 寄存器索引 0..8；-1 表示用 max_bytes 固定长度；默认 -1"},
                            @"max_bytes": @{@"type": @"number", @"minimum": @1, @"maximum": @65536, @"description": @"单次最多拷贝字节数 1..65536；默认 256"},
                        },
                    },
                },
            },
        },
        @{
            @"name": @"native_call",
            @"description": @"Lightweight direct ARM64 native function call (no QBDI overhead). Requires allow_mutation=true. Supports x0..x7 integer/pointer args, d0..d7 double args, x8 sret buffer, and call-owned mutable buffers[] returning afterHex.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"allow_mutation": @{@"type": @"boolean", @"description": @"Explicit opt-in required to directly execute native target code (must be true)"},
                    @"module": @{@"type": @"string", @"description": @"Loaded image name/path; omit to search RTLD_DEFAULT or main executable"},
                    @"image": @{@"type": @"string", @"description": @"Alias for module"},
                    @"symbol": @{@"type": @"string", @"description": @"Exported C symbol name (alternative to addr/rva/vmaddr)"},
                    @"addr": @{@"type": @"string", @"description": @"Absolute executable address (hex string)"},
                    @"rva": @{@"type": @"string", @"description": @"ASLR-safe offset from image load_address (hex string)"},
                    @"vmaddr": @{@"type": @"string", @"description": @"ASLR-safe unslid Mach-O vmaddr (hex string)"},
                    @"args": @{@"type": @"array", @"maxItems": @8, @"items": @{@"oneOf": @[@{@"type": @"number"}, @{@"type": @"string"}]}, @"description": @"Up to 8 integer/pointer arguments (x0..x7)"},
                    @"float_args": @{@"type": @"array", @"maxItems": @8, @"items": @{@"type": @"number"}, @"description": @"Up to 8 IEEE-754 double arguments (d0..d7)"},
                    @"buffers": @{@"type": @"array", @"maxItems": @8, @"description": @"Call-owned mutable buffers bound to x0..x7 (<=65536B each, <=131072B total); returned as afterHex", @"items": @{@"type": @"object", @"required": @[@"arg", @"hex"], @"properties": @{@"arg": @{@"type": @"integer", @"minimum": @0, @"maximum": @7}, @"hex": @{@"type": @"string", @"maxLength": @131072}}}},
                    @"sret_size": @{@"type": @"integer", @"minimum": @0, @"maximum": @65536, @"description": @"Optional ARM64 indirect-return buffer size passed in x8 (sret), returned as sretHex"},
                    @"return_float": @{@"type": @"boolean", @"description": @"Include d0 double return register (default true)"},
                },
                @"required": @[@"allow_mutation"],
            },
        },
        @{
            @"name": @"trace_function",
            @"description": @"QBDI instruction-level trace of ONE function: creates a one-shot QBDI VM, instruments the target's module, calls the function on the calling thread with up to 8 integer/pointer arguments, records up to max_insns instructions (instruction + time budgets), then destroys the VM. REPLAY semantics: the function is executed once under instrumentation, so side effects are real; only x0-x7 args are seeded (no stack/float args). Returns retval, stop_reason, truncated, duration and the instruction list. Available in the arm64 jailbreak build only.",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{
                    @"module": @{@"type": @"string", @"description": @"Loaded image name/path; omit to search RTLD_DEFAULT"},
                    @"symbol": @{@"type": @"string", @"description": @"Exported symbol to call/trace, e.g. \"getpid\""},
                    @"addr":   @{@"type": @"string", @"description": @"Absolute code address (hex string or number); alternative to symbol"},
                    @"args":   @{@"type": @"array", @"items": @{@"type": @"number"}, @"description": @"Up to 8 integer/pointer arguments (x0-x7). Numbers or hex strings are accepted."},
                    @"max_insns": @{@"type": @"number", @"minimum": @1, @"maximum": @524288, @"description": @"Recording budget 1..65536 (full) or 1..524288 (compact/edges); default 256"},
                    @"max_ms":    @{@"type": @"number", @"minimum": @50, @"maximum": @30000, @"description": @"Wall-clock budget 50..30000 ms; default 3000. The first trace in a process pays QBDI JIT warmup (observed >800 ms on a real app), so a small budget can end with stop_reason=time-limit on the first call."},
                    @"trace_mode": @{@"type": @"string", @"enum": @[@"full", @"compact", @"edges"], @"description": @"Instruction recording mode: 'full' (disassembly), 'compact' (PC only, 8x capacity), 'edges' (branches/calls/returns only). Default 'full'."},
                    @"extra_modules": @{@"type": @"array", @"maxItems": @16, @"items": @{@"type": @"string"}, @"description": @"Optional companion framework/dylib names to instrument alongside the target module."},
                    @"extra_ranges": @{@"type": @"array", @"maxItems": @16, @"description": @"Optional explicit [{start, end}] executable code ranges (e.g. unpacked/anonymous code pages) to instrument.", @"items": @{@"type": @"object", @"required": @[@"start", @"end"], @"properties": @{@"start": @{@"oneOf": @[@{@"type": @"string"}, @{@"type": @"number"}]}, @"end": @{@"oneOf": @[@{@"type": @"string"}, @{@"type": @"number"}]}}}},
                    @"sret_size": @{@"type": @"integer", @"minimum": @0, @"maximum": @65536, @"description": @"Optional ARM64 indirect-return buffer size (bytes) allocated and passed in x8 (sret) for functions returning std::string or large structs; returned as sretHex."},
                    @"skip_insns": @{@"type": @"integer", @"minimum": @0, @"maximum": @5000000, @"description": @"Optional number of leading matching instructions to execute without recording before capturing up to max_insns."},
                    @"start_pc": @{@"type": @"string", @"description": @"Optional hex/numeric PC address; do not record instructions until execution reaches start_pc."},
                    @"only_at_pcs": @{@"type": @"array", @"maxItems": @16, @"description": @"Optional VMP checkpoint PC filter (up to 16 hex/numeric addresses); only instructions whose PC equals one of these addresses are recorded (e.g. VMP dispatcher br x8 / handler entries).", @"items": @{@"oneOf": @[@{@"type": @"string"}, @{@"type": @"number"}]}},
                    @"pc_ranges": @{@"type": @"array", @"maxItems": @16, @"description": @"Optional PC address filter ranges [{start, end}]; only instructions inside at least one [start, end) range are recorded.", @"items": @{@"type": @"object", @"required": @[@"start", @"end"], @"properties": @{@"start": @{@"oneOf": @[@{@"type": @"string"}, @{@"type": @"number"}]}, @"end": @{@"oneOf": @[@{@"type": @"string"}, @{@"type": @"number"}]}}}},
                    @"record_regs": @{@"type": @"boolean", @"description": @"Include x0..x30, sp, and nzcv snapshots on each recorded instruction (default false)."},
                    @"allow_vmp_hazard": @{@"type": @"boolean", @"description": @"Override pre-flight guard refusing QBDI on x30-relative inline jump-table VMP dispatchers (default false)."},
                    @"record_mem": @{@"type": @"boolean", @"description": @"Record per-instruction memory reads/writes [{op,addr,size,val}] via QBDI POSTINST for VMP memory-aware taint slicing and lookup-table analysis (default false)."},
                },
            },
        },
        @{
            @"name": @"list_hooks",
            @"description": @"List all dynamic hooks installed this session (slot, kind, name, hit count, enabled, retired). Slots are monotonic; a soft-disabled hook shows enabled=false, a hard-unhooked hook shows retired=true.",
            @"inputSchema": @{@"type": @"object", @"properties": @{}},
        },
        @{
            @"name": @"unhook",
            @"description": @"Uninstall a dynamic hook by slot. Default soft stop: recording stops, thunk keeps forwarding, patch stays. hard=true restores the original code (inline: saved entry bytes via DobbyCodePatch; method: original IMP) and marks the slot retired; import hooks only support soft. Hard unhook is best-effort against already-running threads (in-flight calls finish through the retained trampoline).",
            @"inputSchema": @{
                @"type": @"object",
                @"properties": @{@"slot": @{@"type": @"number", @"description": @"Hook slot id"}, @"hard": @{@"type": @"boolean", @"description": @"true: restore original code/IMP and retire the slot; false/default: only stop recording"}},
                @"required": @[@"slot"],
            },
        },
    ];
    NSMutableArray *tools = [NSMutableArray array];
    NSSet *mutations = [NSSet setWithArray:@[@"hook_method", @"hook_inline", @"hook_import", @"unhook", @"native_call", @"trace_function", @"objc_call", @"objc_build_gpb", @"run_hook_selftest", @"trace_live_arm", @"trace_live_cancel", @"run_live_selftest"]];
    for (NSDictionary *definition in base) {
        NSMutableDictionary *d = [definition mutableCopy];
        NSMutableDictionary *schema = [d[@"inputSchema"] mutableCopy];
        NSMutableDictionary *properties = [schema[@"properties"] mutableCopy] ?: [NSMutableDictionary dictionary];
        NSString *name = d[@"name"];
        if ([mutations containsObject:name]) {
            properties[@"process_generation"] = @{@"type": @"string", @"description": @"Current processGeneration from get_capabilities; stale/missing generations are rejected before mutation"};
            NSMutableArray *required = [schema[@"required"] mutableCopy] ?: [NSMutableArray array];
            [required addObject:@"process_generation"]; schema[@"required"] = required;
        }
        if ([name hasPrefix:@"hook_"]) {
            properties[@"update_slot"] = @{@"type": @"integer", @"minimum": @0, @"maximum": @255, @"description": @"Hot-update observation options in-place on an already-installed active hook slot (capture_memory.max_bytes, describe_args, describe_max_bytes, capture_callstack, capture_multi, sample_every, max_hits, enabled) without altering its patch or ABI"};
            properties[@"enabled"] = @{@"type": @"boolean", @"description": @"Used with update_slot to re-enable or soft-pause an existing hook slot"};
            properties[@"capture_callstack"] = @{@"type": @"boolean", @"description": @"Capture synchronous libunwind call stack on hit (default true). Set false for VMP/obfuscated/CFI-less functions to avoid unwinding overhead or malformed frames (direct caller LR is still recorded)."};
            if ([name isEqualToString:@"hook_import"]) {
                properties[@"allow_hot_libc"] = @{@"type": @"boolean", @"description": @"Explicitly allow fishhook rebinding of high-frequency core libc imports like memcpy/memmove/memset/strlen (default false; discouraged because it can starve the agent)."};
                properties[@"image"] = @{@"type": @"string", @"maxLength": @127, @"description": @"Optional Mach-O image name/substring to rebind via rebind_symbols_image instead of global rebind_symbols across all images."};
            }
            properties[@"describe_max_bytes"] = @{@"type": @"number", @"minimum": @1, @"maximum": @65536, @"description": @"Preview byte cap for NSData/NSString (1..65536; default 1024, or 4096 when capture_return=true; alias preview_bytes)"};
            properties[@"preview_bytes"] = @{@"type": @"number", @"minimum": @1, @"maximum": @65536, @"description": @"Alias for describe_max_bytes (1..65536)"};
            properties[@"spill_to_file"] = @{@"type": @"boolean", @"description": @"Spill large captured NSData/NSString payloads to sandbox tmp/idh-captures/<gen>/... and return file_path readable via read_file"};
            properties[@"max_hits"] = @{@"type": @"integer", @"minimum": @0, @"maximum": @1000000, @"description": @"Auto soft-pause threshold (default 10000; 0 = unlimited; marks partial:true when reached)"};
            properties[@"sample_every"] = @{@"type": @"integer", @"minimum": @1, @"maximum": @100000, @"description": @"Record 1 in N hits (default 1)"};
            properties[@"arg_contains"] = @{@"type": @"string", @"maxLength": @127, @"description": @"Case-insensitive substring filter on described args/detail; unmatched hits are not logged"};
            properties[@"exclude_main_thread"] = @{@"type": @"boolean", @"description": @"Skip hits on the main thread (pthread_main_np()==1) at hit-time BEFORE libunwind or max_hits accounting (ideal for isolating worker/network thread pools)."};
            properties[@"thread_name"] = @{@"type": @"string", @"maxLength": @63, @"description": @"Hit-time case-insensitive substring filter matched against pthread name OR active GCD dispatch queue label BEFORE libunwind."};
            properties[@"exclude_thread_name"] = @{@"type": @"string", @"maxLength": @63, @"description": @"Hit-time case-insensitive substring exclusion filter matched against pthread name OR active GCD dispatch queue label BEFORE libunwind."};
            properties[@"capture_full_regs"] = @{@"type": @"boolean", @"description": @"Export full x0..x28, fp, lr, sp, nzcv, fpcr, fpsr in rawRegisters (default false; useful for Swift x20/x21 and VMP x19..x28)."};
            properties[@"capture_simd"] = @{@"type": @"boolean", @"description": @"Export q0..q31 SIMD vector registers in eventPayload.simd (default false; useful for NEON/AES/SHA crypto hooks)."};
            properties[@"allow_mutation"] = @{@"type": @"boolean", @"description": @"Explicit opt-in required to activate declarative override_return or override_args (default false)."};
            properties[@"override_return"] = @{@"oneOf": @[@{@"type": @"integer"}, @{@"type": @"boolean"}, @{@"type": @"string"}], @"description": @"Declarative return value override (x0) when allow_mutation=true (requires post ABI declaration; useful for bypassing anti-tamper or SSL pinning)."};
            properties[@"override_args"] = @{@"type": @"object", @"description": @"Declarative entry argument register overrides mapping x0..x7 to integer/hex values when allow_mutation=true."};
        }
        if ([name hasPrefix:@"hook_"] && ![name isEqualToString:@"hook_method"]) {
            properties[@"abi"] = @{@"type": @"object", @"description": @"Required for C post capture: fixed GPR declaration, no variadic/float/aggregate/exception unwinding",
                @"properties": @{@"arguments": @{@"type": @"array", @"maxItems": @32, @"items": @{@"type": @"string", @"enum": @[@"pointer", @"object", @"u64", @"i64", @"u32", @"i32", @"u16", @"i16", @"u8", @"i8", @"bool"]}},
                    @"return": @{@"type": @"string", @"enum": @[@"void", @"pointer", @"object", @"u64", @"i64", @"u32", @"i32", @"u16", @"i16", @"u8", @"i8", @"bool"]},
                    @"variadic": @{@"type": @"boolean"}, @"exception_unwind": @{@"type": @"boolean"}}, @"required": @[@"arguments", @"return"]};
        }
        if ([name isEqualToString:@"hook_method"]) {
            properties[@"post_abi"] = @{@"type": @"string", @"enum": @[@"fixed-nonvariadic"],
                @"description": @"Required for post capture: caller confirms fixed nonvariadic prototype; Objective-C metadata alone cannot detect ... methods"};
        }
        if ([name isEqualToString:@"query_events"] || [name isEqualToString:@"wait_events"]) {
            for (NSString *key in @[@"process_generation", @"call_id", @"parent_call_id", @"hook_id", @"phase",@"async_task_id",@"swift_task_id"])
                properties[key] = @{@"type": @"string", @"description": [key isEqualToString:@"hook_id"]
                    ? @"Exact structured hookId filter, format '<processGeneration>:hook:<slot>' (from list_hooks)"
                    : @"Exact structured event-context filter; legacy records without the field do not match"};
            properties[@"exclude_main_thread"] = @{@"type": @"boolean", @"description": @"Exclude events recorded on the main thread (isMainThread=true)"};
            properties[@"thread_name"] = @{@"type": @"string", @"description": @"Case-insensitive substring filter matching either threadName or dispatchQueue"};
            properties[@"dispatch_queue"] = @{@"type": @"string", @"description": @"Case-insensitive substring filter on GCD dispatchQueue label"};
            if ([name isEqualToString:@"query_events"]) {
                properties[@"group_by_thread"] = @{@"type": @"boolean", @"description": @"Attach thread_pools[] summarizing matched events grouped by normalized GCD queue / worker thread pool family"};
            }
        }
        if ([name isEqualToString:@"trace_function"])
            properties[@"buffers"] = @{@"type":@"array",@"maxItems":@8,
                @"description":@"Optional call-owned mutable copies for pointer arguments; released after replay. At most 8192 bytes each / 32768 total. Supply matching args/lengths and a known fixed GPR prototype.",
                @"items":@{@"type":@"object",@"required":@[@"arg",@"hex"],@"properties":@{
                    @"arg":@{@"type":@"integer",@"minimum":@0,@"maximum":@7},@"hex":@{@"type":@"string",@"maxLength":@16384}}}};
        if ([name isEqualToString:@"trace_function"]) {
            d[@"description"] = @"QBDI one-shot replay of a known fixed-GPR function (up to eight arguments, no stack/float/aggregate reconstruction). Supports linked arm64 and PAC-enabled arm64e builds. Optional buffers create call-owned mutable copies for pointer arguments, returned as bounded afterHex. Side effects are real. Check call_ok, retval_valid, stop_reason and instruction coverage; an early stop is not a valid function result. Instruction/time limits are cooperative, not a hard cancellation of uninstrumented native calls.";
            properties[@"args"] = @{@"type":@"array",@"maxItems":@8,
                @"items":@{@"oneOf":@[@{@"type":@"number"},@{@"type":@"string"}]},
                @"description":@"Known fixed-GPR arguments x0-x7, integer numbers or hex strings. A buffer descriptor replaces its matching pointer argument."};
        }
        if ([name isEqualToString:@"hook_method"])
            d[@"description"] = @"Observe an Objective-C method. Runtime-declared fixed GPR/object arguments support bounded packed-stack forwarding for post capture; float/aggregate/variadic/exception ABI is not supported. Configuration is validated before installation and immutable after publication. Events expose phase/callId/parentCallId/payload.";
        if ([name isEqualToString:@"hook_inline"])
            d[@"description"] = @"Observe a native function via Dobby at a verified runtime address or module/symbol. Entry-only is the default; post requires an explicit fixed-GPR abi declaration and supports bounded stack forwarding. No variadic, float/aggregate or exception-unwind post. Events expose phase/callId/parentCallId/payload. Hard inline removal is refused without thread quiescence; soft stop retains the patch until target restart. Check actual backend availability.";
        if ([name isEqualToString:@"hook_import"])
            d[@"description"] = @"Observe a resolvable executable imported C symbol via fishhook. Registration covers present/future images with a fixed resolved-symbol forwarding target; per-image interposer chains are not preserved and successful GOT coverage must be confirmed by hits and entry/leave events. Post requires an explicit fixed-GPR abi declaration. Configuration is immutable; only soft stop is supported. Missing/data/allocator/runtime symbols are rejected before registration.";
        if ([name isEqualToString:@"unhook"])
            d[@"description"] = @"Stop recording. hard=true restores an owned ObjC IMP; inline hard removal refuses without thread quiescence, leaving state unchanged. Import supports soft stop only. Retired slot configuration is never reused.";
        schema[@"properties"] = properties; d[@"inputSchema"] = schema; [tools addObject:d];
    }
    [tools addObject:@{@"name": @"get_call", @"description": @"Read a function invocation by structured call_id, pairing entry/leave and retained synchronous descendants. Reports missing retention and output limits; does not infer asynchronous/full native call graphs.",
        @"inputSchema": @{@"type": @"object", @"required": @[@"call_id"], @"properties": @{
            @"call_id": @{@"type": @"string"}, @"include_children": @{@"type": @"boolean"},
            @"limit": @{@"type": @"number", @"minimum": @1, @"maximum": @200},
            @"max_blob_bytes": @{@"type": @"number", @"minimum": @0, @"maximum": @8192},
            @"max_output_bytes": @{@"type": @"number", @"minimum": @4096, @"maximum": @2097152}}}}];
    [tools addObject:@{@"name": @"run_hook_selftest", @"description": @"Explicit native ABI/structured-event diagnostic on IDH-owned synthetic fixtures only. Optional fixed-C getpid import is soft-stopped and retained until target restart. Does not issue business requests or call a signing oracle.",
        @"inputSchema": @{@"type": @"object", @"required": @[@"process_generation"], @"properties": @{
            @"process_generation": @{@"type": @"string"}, @"include_c_import": @{@"type": @"boolean"},
            @"include_native_backends": @{@"type": @"boolean", @"description": @"Test linked Inline/QBDI using IDH-owned pure fixtures, including packed stack/PAC calls and QBDI instruction budget. Leaves a soft-stopped native patch until target restart."}}}}];
    [tools addObjectsFromArray:@[
        @{@"name":@"trace_live_arm",@"description":@"Arm one actual next invocation of an enabled Inline hook. Captures GPR (and optional SIMD) + flags and executes the original once under QBDI on its original thread and App stack; no replay or pointer substitution. Requires known normal return; exceptions/longjmp are unsupported. Record budgets stop recording only; they never abort the App call. At most eight retained sessions until restart.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"slot",@"normal_return"],@"properties":@{
            @"process_generation":@{@"type":@"string"},@"slot":@{@"type":@"integer",@"minimum":@0,@"maximum":@255},
            @"normal_return":@{@"type":@"boolean"},@"max_insns":@{@"type":@"integer",@"minimum":@1,@"maximum":@524288},
            @"max_ms":@{@"type":@"integer",@"minimum":@1,@"maximum":@30000},@"skip_insns":@{@"type":@"integer",@"minimum":@0,@"maximum":@5000000},
            @"trace_mode":@{@"type":@"string",@"enum":@[@"full",@"compact",@"edges"],@"description":@"Recording mode: 'full' (448B/insn w/ disasm, max 65536), 'compact' (32B/insn no disasm, max 524288), 'edges' (branches/calls/returns only, max 524288). Default 'full'."},
            @"extra_modules":@{@"type":@"array",@"maxItems":@16,@"items":@{@"type":@"string"},@"description":@"Optional companion framework/dylib names to instrument alongside the target module."},
            @"extra_ranges":@{@"type":@"array",@"maxItems":@16,@"description":@"Optional [{start,end}] executable code ranges (e.g. unpacked/anonymous code) to instrument.",@"items":@{@"type":@"object",@"required":@[@"start",@"end"],@"properties":@{@"start":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]},@"end":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}}}},
            @"start_pc":@{@"type":@"string",@"description":@"Optional hex/numeric PC; do not record until PC hits start_pc"},
            @"only_at_pcs":@{@"type":@"array",@"maxItems":@16,@"description":@"Optional VMP checkpoint PC filter (up to 16 hex/numeric addresses); record only when PC matches one of these checkpoints (e.g. VMP dispatcher br x8)",@"items":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}},
            @"pc_ranges":@{@"type":@"array",@"maxItems":@16,@"description":@"Optional [{start,end}] ranges; record only instructions inside these ranges",@"items":@{@"type":@"object",@"required":@[@"start",@"end"],@"properties":@{@"start":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]},@"end":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}}}},
            @"record_simd":@{@"type":@"boolean",@"description":@"Record q0_q31 SIMD registers per instruction (default true when max_insns<=16384, false above to avoid OOM)"},
            @"allow_vmp_hazard":@{@"type":@"boolean",@"description":@"Override pre-flight guard refusing QBDI on x30-relative inline jump-table VMP dispatchers (default false)"},
            @"record_mem":@{@"type":@"boolean",@"description":@"Record per-instruction memory reads/writes [{op,addr,size,val}] via QBDI POSTINST for VMP memory-aware taint slicing and lookup-table detection (default false)"},
            @"capture_callstack":@{@"type":@"boolean",@"description":@"Capture libunwind call stack at trace entry (default true; set false for VMP/CFI-less functions)"},
            @"stack_bytes":@{@"type":@"integer",@"minimum":@0,@"maximum":@32768,@"description":@"Stack window bytes captured at entry SP (default 256, max 32768)"},
            @"snapshot_only":@{@"type":@"boolean",@"description":@"Capture atomic entry CPU (GPR/SIMD/TPIDR_EL0/TPIDRRO_EL0) + stack_bytes on next call and return natively without entering QBDI (default false)"},
            @"thread_id":@{@"type":@"string"}}}},
        @{@"name":@"trace_live_read",@"description":@"Read pending/completed actual-call trace and bounded instruction pages, entry/exit CPU, original stack bytes, synchronous unwind and recording truncation. Does not execute the target. Native execution outside the target module is counted as opaque transfers.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"trace_id"],@"properties":@{@"trace_id":@{@"type":@"string"},@"offset":@{@"type":@"integer",@"minimum":@0},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@1024}}}},
        @{@"name":@"trace_live_cancel",@"description":@"Cancel an armed capture before a real call claims it. Never cancels an executing App function. Inline patch remains until target restart.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"trace_id"],@"properties":@{@"process_generation":@{@"type":@"string"},@"trace_id":@{@"type":@"string"}}}},
        @{@"name":@"run_live_selftest",@"description":@"Explicit IDH-owned live-call, exactly-once side effect, packed stack, SIMD, scratch registers, recording budget and unwind fixture tests. No business signing oracle. Restart target afterward.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}}
    ]];
    [tools addObjectsFromArray:@[
      @{@"name":@"get_dispatch_entry_state",@"description":@"Read explicit private libdispatch callout preparation, native ownership and forwarding state. Default off. Callback execution has no inferred source registration or enqueue edge.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"configure_dispatch_entry",@"description":@"Opt in to the actual two-pointer private libdispatch callout, discovered from an owned public source callback and validated against the complete recognized A64/PAC call prefix. Requires an independently configured bounded async window to record App callbacks. Existing observed task identity takes precedence; unobserved registration remains empty. Does not read private dispatch object layouts.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"enabled"],@"properties":@{@"process_generation":@{@"type":@"string"},@"enabled":@{@"type":@"boolean"}}}},
      @{@"name":@"run_dispatch_entry_selftest",@"description":@"Run owned native private-dispatch ABI, unchanged context/function, repeated preexisting source delivery and disable fixtures. Refuses an active async window. Native patch remains until restart.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}},
      @{@"name":@"get_swift_events",@"description":@"Read the bounded native Swift scheduler event ring: exact creation lifetime, enqueue, native job entry/return, authoritative current Task, completion and retrospective completion recovery. schedulerSeq belongs to this ring, independently of query_events seq. Reports overwritten entries; a job container is separate from Swift parenthood. Live generation only.",@"inputSchema":@{@"type":@"object",@"properties":@{@"after_seq":@{@"type":@"integer",@"minimum":@0,@"maximum":@9007199254740991LL},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@64},@"swift_task_id":@{@"type":@"string"}}}},
      @{@"name":@"get_swift_state",@"description":@"Read Swift runtime preparation and bounded task lifetime counters. Default off. Native job return, runtime completion entry and task identity observations are distinct; no Job/TaskLocal private layout is read.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"get_swift_tasks",@"description":@"Read observed Swift task creation lifetimes, authoritative current-task observations, selected native scheduler entries and calibrated runtime completion evidence. Creation source is separate from Swift structured parenthood. Old task addresses are never identities.",@"inputSchema":@{@"type":@"object",@"properties":@{@"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@512},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@16}}}},
      @{@"name":@"configure_swift_capture",@"description":@"Explicit bounded Swift task observation. First enable runs owned compiler-generated ABI/TaskLocal calibration and retains typed runtime forwarding adapters until restart. No task, executor, priority, TaskLocal value or closure is replaced. Existing recorded lifetimes continue to observe completion after disable.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"enabled"],@"properties":@{@"process_generation":@{@"type":@"string"},@"enabled":@{@"type":@"boolean"},@"max_tasks":@{@"type":@"integer",@"minimum":@1,@"maximum":@128},@"max_ms":@{@"type":@"integer",@"minimum":@1,@"maximum":@60000}}}},
      @{@"name":@"run_swift_selftest",@"description":@"Run owned compiler-generated Swift Tasks through sleep/yield, MainActor and async-let; verify inherited/detached TaskLocal values, identity lifetimes, original results and runtime final continuations. Refuses to replace an active Swift capture; retains native adapters until restart.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}},
      @{@"name":@"get_operation_state",@"description":@"Read bounded operation submission/execution identities and separately sampled public lifecycle. Original operation, dependencies and cancellation are preserved. A start callback return does not imply asynchronous operation completion. Ordinary executionBlocks may contain forwarding wrappers; actual worker invokers are calibrated per process.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"run_operation_selftest",@"description":@"Run owned NSOperation/NSBlockOperation dependency, distinct worker identity, asynchronous lifecycle, cancellation, pending-disable and budget tests on isolated queues. Installs bounded typed scheduler adapters until process restart and disables the capture window on exit.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}},
      @{@"name":@"get_unwind_state",@"description":@"Read bounded canonical frame recipes, verified code identity and recovery/refusal counters. No App CFI or code is patched; disabled slots are never reused.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"register_unwind_recipe",@"description":@"Opt in to read-only recovery for a function with independent LC_FUNCTION_STARTS bounds. A bounded A64 CFG/save-state validator rejects unsupported instructions, PAC frames and ambiguous SP/FP state. Capture rechecks code bytes, current stack, saved registers and unsigned LR callsite; an opted-in recipe takes precedence over system metadata, and refusal stops the capture at a reported boundary. Does not scan FP or make arbitrary missing metadata recoverable.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"address"],@"properties":@{@"process_generation":@{@"type":@"string"},@"address":@{@"type":@"string",@"description":@"Current executable address inside the function, strict 0x hex; recipe uses independent exact function bounds, at most 1024 bytes."}}}},
      @{@"name":@"set_unwind_recipe_enabled",@"description":@"Enable/disable a registered read-only recipe in the current process. No metadata patch is installed or removed; slot identity remains until process restart.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"recipe_slot",@"enabled"],@"properties":@{@"process_generation":@{@"type":@"string"},@"recipe_slot":@{@"type":@"integer",@"minimum":@1,@"maximum":@32},@"enabled":@{@"type":@"boolean"}}}},
      @{@"name":@"run_unwind_selftest",@"description":@"Run an owned real missing-CFI assembly fixture. Checks saved x19/x20/FP, x19-based DWARF CFA/root, original CPU/return behavior, disabled baseline and V3 provenance. Only its owned recipe slot is temporarily enabled; original configuration is restored.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}},
      @{@"name":@"get_timer_state",@"description":@"Read bounded RunLoop timer bindings and independently calibrated Foundation callback entry support. An unregistered timer entry is not a measured enqueue or recovered registration.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"get_async_registrations",@"description":@"Read bounded callback registrations separately from individual deliveries. A registered-handler edge is not a measured enqueue. Registrations and task IDs are process-local; inactive, unobserved and outside-window callbacks continue unchanged.",@"inputSchema":@{@"type":@"object",@"properties":@{@"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@128},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@8}}}},
      @{@"name":@"get_flow_diagnostics",@"description":@"Read a bounded ring of uncertain stack boundaries with precise stop reason and last native PC/SP/FP. CandidateTaskId is diagnostic only, not an established parent. Raw stacks are resolved on this reader thread.",@"inputSchema":@{@"type":@"object",@"properties":@{@"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@16},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@4}}}},
      @{@"name":@"configure_async_capture",@"description":@"Opt-in bounded scheduler correlation, including RunLoop timers with calibrated native entry. Real registration/delivery, unknown-registration callback entry and true submission remain separate. Six public async/after/group submission imports, three group/block notification imports, two public block constructors and bounded dispatch source adapters. Source registrations and repeated deliveries have separate identities; source function handlers retain the original libdispatch-supplied context. Selected first submissions of blocks created during capture preserve their original outer metadata and track the inner callback; reused-before-start is unresolved. Preexisting/unknown blocks pass through. Existing pending work keeps its identity after capture is disabled. NSOperation uses typed public Method adapters. Swift Task observation is enabled separately with configure_swift_capture; other private schedulers are not inferred. Restart clears retained forwarding patches.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"enabled"],@"properties":@{@"process_generation":@{@"type":@"string"},@"enabled":@{@"type":@"boolean"},@"capture_roots":@{@"type":@"boolean"},@"queue_exclude":@{@"type":@"array",@"maxItems":@8,@"items":@{@"type":@"string"}},@"root_queue_include":@{@"type":@"array",@"maxItems":@8,@"items":@{@"type":@"string"}},@"root_callback_include":@{@"description":@"Optional root callback labels, at most eight case-insensitive substrings. NSTimer factories label the observed target class/selector or NSTimer.block; unknown labels do not match. Descendants retain propagation; this does not infer the executed IMP or an old timer target.",@"type":@"array",@"maxItems":@8,@"items":@{@"type":@"string"}},@"root_api_include":@{@"type":@"array",@"maxItems":@8,@"items":@{@"type":@"string"}},@"max_tasks":@{@"type":@"integer",@"minimum":@1,@"maximum":@256},@"max_ms":@{@"type":@"integer",@"minimum":@1,@"maximum":@60000}}}},
      @{@"name":@"get_async_tasks",@"description":@"Read bounded observed GCD causal edges, submitter call/task and execution TID. Async edges are separate from native stacks and synchronous parentCallId. Pending is not completion; no guessed edges.",@"inputSchema":@{@"type":@"object",@"properties":@{@"task_id":@{@"type":@"string"},@"offset":@{@"type":@"integer",@"minimum":@0,@"maximum":@1024},@"limit":@{@"type":@"integer",@"minimum":@1,@"maximum":@128}}}},
      @{@"name":@"get_flow_state",@"description":@"Read bounded async and nonlocal-exit protection counters. Thread-local counters refer to the handling thread; no arbitrary thread state mutation.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
      @{@"name":@"run_flow_selftest",@"description":@"Explicit IDH-owned exception/longjmp cleanup, caught exception, GCD context propagation, bounded budget and worker-reuse fixtures. Does not run business signing functions; restart target after testing.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"}}}}
    ]];
    NSMutableDictionary *controlProperties=[@{
        @"process_generation":@{@"type":@"string"},
        @"address":@{@"type":@"string",@"pattern":@"^0x[0-9a-fA-F]+$"},
        @"native_abi":@{@"type":@"string",@"enum":@[@"darwin-fixed-gpr"]}
    } mutableCopy];
    for(NSDictionary *definition in tools)if([definition[@"name"] isEqual:@"hook_inline"])
        for(NSString *key in @[@"abi",@"describe_args",@"capture_memory",@"capture_after",@"capture_multi",@"capture_ret_multi",@"capture_callstack"])
            if(definition[@"inputSchema"][@"properties"][key])controlProperties[key]=definition[@"inputSchema"][@"properties"][key];
    NSMutableDictionary *controlABI=[controlProperties[@"abi"] mutableCopy];
    controlABI[@"description"]=@"Known fixed GPR arguments/return. Native-control mode handles standard C++/ObjC exceptions and observed nonlocal jumps; variadic, aggregate, floating and special Swift ABI declarations are unavailable.";
    NSMutableDictionary *controlABIProperties=[controlABI[@"properties"] mutableCopy];[controlABIProperties removeObjectForKey:@"exception_unwind"];controlABI[@"properties"]=controlABIProperties;controlProperties[@"abi"]=controlABI;
    [tools addObjectsFromArray:@[
        @{@"name":@"prepare_control_trace",@"description":@"Prepare an explicit original-call QBDI native-control root. Requires a current aligned function address and a known fixed nonvariadic GPR ABI. Runs one owned native exception/jump calibration, consuming one of the shared eight retained sessions. Preserves original native SP/LR across opaque helpers and resumes actual inside catch/setjmp continuations; outside exits have no fabricated return. Optional memory windows are copied at the real entry/return. Swift/special register ABIs and arbitrary asynchronous signals inside a running VM are outside this mode. No business function is invoked by preparation. Patches remain until restart; an unarmed root forwards silently.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"address",@"native_abi",@"abi"],@"properties":controlProperties}},
        @{@"name":@"trace_control_arm",@"description":@"Arm the next actual call of a prepared native-control root; never replay or replace arguments. Uses the original thread/stack, standard native C/C++/ObjC boundaries and exact PC/SP continuation ownership. Recording limits never abort the original call. Read with trace_live_read; cancel a pending capture with trace_live_cancel. The original normal-return arm mode remains separate.",
          @"inputSchema":@{@"type":@"object",@"required":@[@"process_generation",@"slot"],@"properties":@{
            @"process_generation":@{@"type":@"string"},@"slot":@{@"type":@"integer",@"minimum":@0,@"maximum":@255},
            @"max_insns":@{@"type":@"integer",@"minimum":@1,@"maximum":@524288},@"max_ms":@{@"type":@"integer",@"minimum":@1,@"maximum":@30000},
            @"trace_mode":@{@"type":@"string",@"enum":@[@"full",@"compact",@"edges"]},
            @"extra_modules":@{@"type":@"array",@"maxItems":@16,@"items":@{@"type":@"string"}},
            @"extra_ranges":@{@"type":@"array",@"maxItems":@16,@"items":@{@"type":@"object",@"required":@[@"start",@"end"],@"properties":@{@"start":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]},@"end":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}}}},
            @"skip_insns":@{@"type":@"integer",@"minimum":@0,@"maximum":@5000000},
            @"start_pc":@{@"type":@"string"},
            @"only_at_pcs":@{@"type":@"array",@"maxItems":@16,@"items":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}},
            @"pc_ranges":@{@"type":@"array",@"maxItems":@16,@"items":@{@"type":@"object",@"required":@[@"start",@"end"],@"properties":@{@"start":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]},@"end":@{@"oneOf":@[@{@"type":@"string"},@{@"type":@"number"}]}}}},
            @"record_simd":@{@"type":@"boolean"},@"record_mem":@{@"type":@"boolean"},@"capture_callstack":@{@"type":@"boolean"},@"stack_bytes":@{@"type":@"integer",@"minimum":@0,@"maximum":@32768},@"thread_id":@{@"type":@"string"}}}},
        @{@"name":@"get_control_trace_state",@"description":@"Read native-control preparation/calibration, retained roots/continuations and the shared eight-session budget. Does not install or execute anything.",@"inputSchema":@{@"type":@"object",@"properties":@{}}},
        @{@"name":@"run_control_selftest",@"description":@"Run owned real native C++/ObjC inside/outside catches, destructor/finally, observed setjmp/longjmp/siglongjmp, mask and 0-to-1 behavior, recursive root, adjacent native calls, retained disabled forwarding, recording budget and cancellation. force_breakpoints:true independently exercises the owned Mach checkpoint backend. Requires a fresh process with eight unused sessions and no async window; restart afterward. Business functions are not called.",@"inputSchema":@{@"type":@"object",@"required":@[@"process_generation"],@"properties":@{@"process_generation":@{@"type":@"string"},@"force_breakpoints":@{@"type":@"boolean"}}}}
    ]];
    return tools;
}
