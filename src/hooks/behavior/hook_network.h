// hook_network.h — 网络 hook 内部协作接口
//
// dylib 自身的 HTTP 服务也使用 socket/send/recv。通用 socket 抓包必须先把这个 fd 标记为
// 内部 fd，否则 MCP/Web 面板自己的请求会被当成目标 App 的业务流量，既污染证据，也可能
// 在日志落盘时形成递归。

#ifndef DH_HOOK_NETWORK_H
#define DH_HOOK_NETWORK_H
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

void dh_net_mark_internal_fd(int fd);

// read/write/close have one native owner in hook_file.m. These observers never
// call the original I/O function or install a second replacement for it.
int dh_net_shared_fd_is_socket(int fd); // SO_TYPE, preserving caller errno
void dh_net_observe_shared_read(int fd, const void *bytes, ssize_t result);
void dh_net_observe_shared_write(int fd, const void *bytes, ssize_t result);
uint64_t dh_net_shared_close_token(int fd);
void dh_net_observe_shared_close(int fd, uint64_t token, int result);

#ifdef __cplusplus
}
#endif

#endif // DH_HOOK_NETWORK_H
