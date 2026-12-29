#ifndef IDH_MACH_TRANSPORT_H
#define IDH_MACH_TRANSPORT_H
#include <mach/mach.h>
#include <sys/types.h>
#include <stdint.h>
#include <stddef.h>
#define IDH_MACH_SERVICE "cy:com.decrypthub.idhjd.ipc.v4"
#define IDH_MACH_PROTOCOL 4u
#define IDH_MACH_MSG 0x49444836u
#define IDH_LOOPBACK_HELLO_MAGIC 0x49444837u
#define IDH_LOOPBACK_WELCOME_MAGIC 0x49444838u
#define IDH_LOOPBACK_KEY_LEN 32u
#define IDH_TRANSPORT_MACH 0u
#define IDH_TRANSPORT_MACH_EXT 1u
#define IDH_TRANSPORT_LOOPBACK 2u
typedef struct {
    uint32_t audit[8];
    pid_t pid;
    uid_t euid;
    uint32_t pidversion;
    uint32_t transport;
    int detail_errno;
    char detail[32];
    char executable[4096];
} IDHMachPeer;
typedef struct {
    int listen_fd;
    uint16_t port;
    uint8_t key[IDH_LOOPBACK_KEY_LEN];
} IDHLoopbackServer;
mach_port_t IDHMachCheckIn(const char *service);
int IDHMachClientOpen(const char *service,unsigned timeout_ms,IDHMachPeer *daemon);
int IDHMachServerAccept(mach_port_t receive,unsigned timeout_ms,IDHMachPeer *app);
void IDHTransportSetInternalFDMarker(void (*marker)(int fd));
int IDHLoopbackServerListen(IDHLoopbackServer *server);
int IDHLoopbackServerVerifyClient(const IDHLoopbackServer *server,int client_fd,unsigned timeout_ms,IDHMachPeer *app);
int IDHMachPublishBootstrapState(const char *service,const IDHLoopbackServer *loopback);
#endif
