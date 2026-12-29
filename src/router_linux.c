#include "router.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define FLAG_GATEWAY 0x2  /* RTF_GATEWAY */
#define FLAG_COMPLETE 0x2 /* ATF_COM */

bool router_find(Router *router)
{
    char line[256], device[ROUTER_DEVICE_LEN], address[46], mask[32];
    unsigned best = 0;
    bool found = false;

    memset(router, 0, sizeof *router);
    FILE *file = fopen("/proc/net/route", "r");
    if (!file)
        return false;
    while (fgets(line, sizeof line, file)) {
        uint32_t to, via;
        unsigned flags, metric;
        if (sscanf(line, "%15s %" SCNx32 " %" SCNx32 " %x %*s %*s %u", device, &to, &via, &flags,
                   &metric) != 5)
            continue; /* the heading */
        if (to != 0 || !(flags & FLAG_GATEWAY) || (found && metric >= best))
            continue;
        struct in_addr in = {.s_addr = via}; /* printed in memory order, so no htonl() */
        inet_ntop(AF_INET, &in, router->address, sizeof router->address);
        snprintf(router->device, sizeof router->device, "%s", device);
        best = metric;
        found = true;
    }
    fclose(file);

    if (!found || !(file = fopen("/proc/net/arp", "r")))
        return found;
    while (fgets(line, sizeof line, file)) {
        unsigned flags, m[6];
        if (sscanf(line, "%45s %*s %x %x:%x:%x:%x:%x:%x %31s %15s", address, &flags, &m[0], &m[1],
                   &m[2], &m[3], &m[4], &m[5], mask, device) != 10)
            continue;
        if (!(flags & FLAG_COMPLETE) || strcmp(address, router->address) ||
            strcmp(device, router->device))
            continue;
        for (int i = 0; i < 6; i++)
            router->mac[i] = (uint8_t)m[i];
        router->has_mac = true;
    }
    fclose(file);
    return true;
}
