#include "dh_capture_bindings.h"
#include <pthread.h>
#include <string.h>
#define DH_ORIGINAL_MAX 256
#define DH_ORIGINAL_NAME_MAX 200
struct original_receipt {char name[DH_ORIGINAL_NAME_MAX];void **slot;};
static struct original_receipt receipts[DH_ORIGINAL_MAX];
static size_t receipt_count;
static unsigned long overflow_count;
static pthread_mutex_t receipt_lock=PTHREAD_MUTEX_INITIALIZER;
int dh_capture_record_original(const char *name,void **slot) {
    if(!name || !slot)return 0;
    size_t length=strnlen(name,DH_ORIGINAL_NAME_MAX);
    if(!length || length==DH_ORIGINAL_NAME_MAX)return 0;
    pthread_mutex_lock(&receipt_lock);
    for(size_t i=0;i<receipt_count;i++)if(receipts[i].slot==slot && !strcmp(receipts[i].name,name)){pthread_mutex_unlock(&receipt_lock);return 1;}
    if(receipt_count==DH_ORIGINAL_MAX){overflow_count++;pthread_mutex_unlock(&receipt_lock);return 0;}
    memcpy(receipts[receipt_count].name,name,length+1);receipts[receipt_count++].slot=slot;
    pthread_mutex_unlock(&receipt_lock);return 1;
}
int dh_capture_original_ready(const char *name,int *known) {
    if(known)*known=0;if(!name)return 0;int found=0,ready=1;
    pthread_mutex_lock(&receipt_lock);
    for(size_t i=0;i<receipt_count;i++)if(!strcmp(receipts[i].name,name)){
        found=1;
        // Aligned static pointer sampling; hook installers retain ownership of writes.
        if(!__atomic_load_n(receipts[i].slot,__ATOMIC_ACQUIRE))ready=0;
    }
    pthread_mutex_unlock(&receipt_lock);if(known)*known=found;return found && ready;
}
size_t dh_capture_original_count(void){pthread_mutex_lock(&receipt_lock);size_t n=receipt_count;pthread_mutex_unlock(&receipt_lock);return n;}
unsigned long dh_capture_original_overflow(void){pthread_mutex_lock(&receipt_lock);unsigned long n=overflow_count;pthread_mutex_unlock(&receipt_lock);return n;}
