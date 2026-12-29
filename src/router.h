/* Asks Linux which router this computer uses. No GTK and no libpcap. */
#ifndef ROUTER_H
#define ROUTER_H

#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char address[46];
    char device[IF_NAMESIZE];
    bool has_mac; /* false until this computer has talked to it */
    uint8_t mac[6];
} Router;

/* Returns false if there is no IPv4 router, e.g. when offline. */
bool router_find(Router *router);

#endif
