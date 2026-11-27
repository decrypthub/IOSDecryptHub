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

extern NSString *const IDHSessionSocketPath;
extern NSString *const IDHSessionStateDirectory;
extern NSString *const IDHSessionModePath;
extern NSString *const IDHSessionRemotePath;

BOOL IDHSessionModeEnabled(void);
NSString *IDHSessionExecutablePath(pid_t pid);
NSDictionary *IDHSessionRequest(NSDictionary *request);
// Strict end-to-end transport budget for startup priming; same protocol/authentication, no fallback.
NSDictionary *IDHSessionRequestWithTimeout(NSDictionary *request, unsigned timeoutMs);
NSDictionary *IDHSessionReadFrame(int fd);
BOOL IDHSessionWriteFrame(int fd, NSDictionary *response);
BOOL IDHSessionReadBytes(int fd, void *bytes, size_t length);
BOOL IDHSessionWriteBytes(int fd, const void *bytes, size_t length);
void IDHSessionConfigureSocket(int fd);
