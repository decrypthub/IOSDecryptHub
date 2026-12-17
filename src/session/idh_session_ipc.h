#import <Foundation/Foundation.h>
#include <sys/types.h>

#define IDH_SESSION_PROTOCOL 3
#define IDH_SESSION_PORT 8088
#define IDH_SESSION_MAX_BATCH 64
#define IDH_SESSION_PENDING_CAPACITY (8 * IDH_SESSION_MAX_BATCH)
// Protocol3 frame: magic, class, length (three network-order uint32 words).
// Events remain64KiB; bounded control/results accommodate worst-case escaped diagnostic rings.
#define IDH_SESSION_FRAME_MAGIC 0x49444833U
#define IDH_SESSION_FRAME_EVENT 1U
#define IDH_SESSION_FRAME_CONTROL 2U
#define IDH_SESSION_MAX_EVENT_BYTES (64 * 1024)
#define IDH_SESSION_MAX_CONTROL_BYTES (4 * 1024 * 1024)
#define IDH_SESSION_MAX_TOOL_ARGUMENT_BYTES (32 * 1024)
#define IDH_SESSION_MAX_TOOL_RESULT_BYTES (IDH_SESSION_MAX_CONTROL_BYTES - 4096)
#define IDH_SESSION_MAX_HTTP_REQUEST_BYTES (64 * 1024)
// Explicit domain RPC only: wait_events <=12s, daemon forward <=15s.
// Default IPC remains2s, constructor priming remains20ms.
#define IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS 18000U

extern NSString *const IDHSessionSocketPath;
extern NSString *const IDHSessionStateDirectory;
extern NSString *const IDHSessionModeDisabledPath;
extern NSString *const IDHSessionRemotePath;

// Prefer a verified root-owned container alias when available; otherwise try the
// current global service endpoint with unchanged root-peer authentication. An OS
// sandbox denial remains a denial (no entitlement, protocol or authority fallback).
NSString *IDHSessionClientSocketPath(void);
BOOL IDHSessionModeEnabled(void);
NSString *IDHSessionExecutablePath(pid_t pid);
NSDictionary *IDHSessionRequest(NSDictionary *request);
// Strict end-to-end budget, same protocol/authentication, no fallback.
// Only action=device_request may opt into the domain budget; all other actions cap at2s.
NSDictionary *IDHSessionRequestWithTimeout(NSDictionary *request, unsigned timeoutMs);
// Last request failure on this thread: {stage,errno,timeout,budgetMs}; nil after success.
// Existing request functions still return nil on transport failure.
NSDictionary *IDHSessionRequestFailureInfo(void);
NSDictionary *IDHSessionReadFrame(int fd);
BOOL IDHSessionWriteFrame(int fd, NSDictionary *response);
BOOL IDHSessionReadBytes(int fd, void *bytes, size_t length);
BOOL IDHSessionWriteBytes(int fd, const void *bytes, size_t length);
void IDHSessionConfigureSocket(int fd);
