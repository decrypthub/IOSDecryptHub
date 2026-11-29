#ifndef IDH_MACH_TRANSPORT_H
#define IDH_MACH_TRANSPORT_H
#include <mach/mach.h>
#include <sys/types.h>
#include <stdint.h>
#define IDH_MACH_SERVICE "cy:com.decrypthub.idhjd.ipc.v4"
#define IDH_MACH_PROTOCOL 4u
#define IDH_MACH_MSG 0x49444836
typedef struct {
    uint32_t audit[8];
    pid_t pid;
    uid_t euid;
    uint32_t pidversion;
    char executable[4096];
} IDHMachPeer;
mach_port_t IDHMachCheckIn(const char *service);
int IDHMachClientOpen(const char *service,unsigned timeout_ms,IDHMachPeer *daemon);
int IDHMachServerAccept(mach_port_t receive,unsigned timeout_ms,IDHMachPeer *app);
#endif
