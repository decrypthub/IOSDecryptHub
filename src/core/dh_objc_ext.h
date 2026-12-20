// dh_objc_ext.h — ObjC 运行时扩展：有界对象句柄池、ARM64 NSInvocation 编组(含浮点与 block)、
// 占位类防护、安全 GPBMessage 构建器、以及基于 malloc_zone_t 的活实例精确 isa 枚举。
#ifndef DH_OBJC_EXT_H
#define DH_OBJC_EXT_H

#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- 有界对象句柄池（绑定当前 processGeneration，含上限与 TTL）----
NSDictionary *dh_objc_handle_retain(id obj, double ttlSeconds);
id dh_objc_handle_resolve(NSString *handleId, NSString **errorOut);
BOOL dh_objc_handle_release(NSString *handleId);

// ---- 占位类/未初始化对象检测与活对象安全校验 ----
BOOL dh_objc_is_placeholder(id obj, NSString *selectorName);
Class dh_objc_validate_live_object(uint64_t addr, uint64_t *isaOut);

// ---- 完整 ABI 安全的 objc_call 执行器（NSInvocation + 句柄 + 浮点 + block + 占位类防护）----
NSDictionary *dh_objc_call_execute(NSDictionary *args);

// ---- 安全 GPBMessage 构建器：+message → 强类型 setter → -data 序列化 / 可选 retain ----
NSDictionary *dh_objc_build_gpb_execute(NSDictionary *args);

// ---- 基于 Darwin malloc_zone_t 的活实例精确 isa 枚举 ----
NSDictionary *dh_objc_find_instances_execute(NSDictionary *args);

#ifdef __cplusplus
}
#endif

#endif // DH_OBJC_EXT_H
