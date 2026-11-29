#include "../src/core/dh_health.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
int main(void){
 dh_transport_snapshot value=dh_health_transport_get();assert(value.port==0 && !strcmp(value.listen,"not-listening"));
 dh_health_transport_set(8089,"loopback");value=dh_health_transport_get();assert(value.port==8089 && !strcmp(value.listen,"loopback"));
 dh_health_transport_set(8090,"any");value=dh_health_transport_get();assert(value.port==8090 && !strcmp(value.listen,"any"));
 dh_health_transport_set(0,"any");value=dh_health_transport_get();assert(value.port==0 && !strcmp(value.listen,"not-listening"));
 dh_health_transport_set(70000,"loopback");value=dh_health_transport_get();assert(value.port==0 && !strcmp(value.listen,"not-listening"));
 dh_health_transport_set(8089,"made-up");value=dh_health_transport_get();assert(value.port==0 && !strcmp(value.listen,"not-listening"));
 puts("PASS core transport snapshot: no HTTP dependency; defaults absent, actual adapter reports, invalid/reset closed");return 0;
}
