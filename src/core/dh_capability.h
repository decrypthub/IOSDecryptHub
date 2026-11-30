// dh_capability.h — 越狱能力与构建身份（纯 C，零客户端依赖）。
#ifndef DH_CAPABILITY_H
#define DH_CAPABILITY_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// 越狱构建身份；保留既有数值 ABI（rootless=2，roothide=3），无其它产品变体。
typedef enum {
    DH_VARIANT_ROOTLESS = 2,     // 越狱 rootless (ElleKit 加载器注入, arm64)
    DH_VARIANT_ROOTHIDE,     // 越狱 roothide (ElleKit 加载器注入, 胖切片 arm64+arm64e)
} dh_variant;

// 能力位 —— compile ∧ runtime 求交。用于变体门控与 get_capabilities 握手。
enum {
    DH_CAPBIT_HOOK_IMPORT   = 1u << 0,  // fishhook 改导入符号表 (GOT/la_symbol_ptr) —— 全平台
    DH_CAPBIT_HOOK_METHOD   = 1u << 1,  // ObjC method swizzle —— 全平台
    DH_CAPBIT_UNPACK        = 1u << 4,  // Mach-O 脱壳
};

dh_variant   dh_variant_current(void);          // 当前越狱构建身份
const char  *dh_variant_id(dh_variant v);       // 机读短名: "rootless"/"roothide"
const char  *dh_variant_label(dh_variant v);    // 人读中文标签
const char  *dh_cpu_arch(void);                 // 编译期 CPU: "arm64"/"arm"/...
uint32_t     dh_capability_bits(void);          // compile ∧ runtime 能力位

#ifdef __cplusplus
}
#endif

#endif // DH_CAPABILITY_H
