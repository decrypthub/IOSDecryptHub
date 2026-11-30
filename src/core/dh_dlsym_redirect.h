// dh_dlsym_redirect.h — dlsym 返回 hook wrapper 的符号表
//
// fishhook 只能改导入符号表; 若目标通过 dlsym(handle, "CCCrypt") 拿函数指针再调用,
// 不会走 import slot。hook dlsym 本身(它通常也是导入符号)可在解析时把已知符号
// 替换成我们的 wrapper, 使 dlsym 路径也能被捕获。
//
// 边界: 注入前已 dlsym 并缓存的指针无法追溯; 仅对注入后的 dlsym 调用生效。

#ifndef DH_DLSYM_REDIRECT_H
#define DH_DLSYM_REDIRECT_H

#include "fishhook.h"
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// 登记 built-in rebinding；名称和 original slot 必须具有 Agent 静态生命周期。
void dh_dlsym_register_rebindings(const struct rebinding *r, size_t n);

// 只对真实解析成功且与 original 同提供者的入口返回 wrapper。
// original 尚未就绪时由 resolved 初始化；未注册/缺失/递归/不同提供者返回 NULL。
void *dh_dlsym_redirect_lookup(const char *symbol, void *resolved);

#ifdef __cplusplus
}
#endif

#endif // DH_DLSYM_REDIRECT_H
