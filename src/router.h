/* Asks the system which router this computer uses. No GTK and no libpcap. */
#ifndef ROUTER_H
#define ROUTER_H

#include <stdbool.h>
#include <stdint.h>

#define ROUTER_DEVICE_LEN 40 /* Linux: a name like eth0. Windows: a GUID. */

typedef struct {
    char address[46];
    char device[ROUTER_DEVICE_LEN];
    bool has_mac; /* false until this computer has talked to it */
    uint8_t mac[6];
} Router;

/* Returns false if there is no IPv4 router, e.g. when offline. */
bool router_find(Router *router);

#endif
