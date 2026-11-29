// dh_capability.c — 见 dh_capability.h

#include "dh_capability.h"
#include <string.h>

// Invalid product identities fail the build; never silently become another variant.
#ifndef DH_VARIANT
#error "DH_VARIANT must be 2 (rootless) or 3 (roothide)"
#endif
#if DH_VARIANT != 2 && DH_VARIANT != 3
#error "Only jailbreak rootless/roothide products are built by this repository"
#endif

dh_variant dh_variant_current(void) { return (dh_variant)DH_VARIANT; }

const char *dh_variant_id(dh_variant v) {
    switch (v) {
        case DH_VARIANT_ROOTLESS:   return "rootless";
        case DH_VARIANT_ROOTHIDE:   return "roothide";
        default:                    return "unknown";
    }
}

const char *dh_variant_label(dh_variant v) {
    switch (v) {
        case DH_VARIANT_ROOTLESS:   return "越狱 rootless (ElleKit 加载器注入)";
        case DH_VARIANT_ROOTHIDE:   return "越狱 roothide (ElleKit 加载器注入, 胖切片)";
        default:                    return "未知变体";
    }
}

const char *dh_cpu_arch(void) {
#if defined(__arm64e__)
    return "arm64e";
#elif defined(__arm64__) || defined(__aarch64__)
    return "arm64";
#elif defined(__arm__)
    return "arm";
#elif defined(__x86_64__)
    return "x86_64";
#else
    return "unknown";
#endif
}

uint32_t dh_capability_bits(void) {
    // 全平台都具备: 改导入符号表 + ObjC swizzle + 脱壳
    uint32_t bits = DH_CAPBIT_HOOK_IMPORT | DH_CAPBIT_HOOK_METHOD | DH_CAPBIT_UNPACK;
    return bits;
}
