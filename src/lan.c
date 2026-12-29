#include "lan.h"

#include "router.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

void lan_address_text(uint32_t address, char text[LAN_ADDRESS_LEN])
{
    struct in_addr in = { .s_addr = htonl(address) };
    inet_ntop(AF_INET, &in, text, LAN_ADDRESS_LEN);
}

const char *lan_parse_range(const char *text, AddressRange *range)
{
    char address[LAN_ADDRESS_LEN];
    int bits = 32;
    const char *slash = strchr(text, '/');
    size_t len = slash ? (size_t)(slash - text) : strlen(text);
    struct in_addr in;

    if (len >= sizeof address)
        return "Enter a network such as 192.168.1.0/24";
    memcpy(address, text, len);
    address[len] = '\0';
    if (inet_pton(AF_INET, address, &in) != 1)
        return "Enter a network such as 192.168.1.0/24";
    if (slash) {
        char *end;
        long value = strtol(slash + 1, &end, 10);
        if (slash[1] < '0' || slash[1] > '9' || *end != '\0' || value > 32)
            return "The number after the slash goes from 22 to 32";
        if (value < 22)
            return "That network is too large. Use /22 or higher, which is up to 1,024 addresses";
        bits = (int)value;
    }
    uint32_t mask = UINT32_MAX << (32 - bits); /* bits is at least 22 */
    range->first = ntohl(in.s_addr) & mask;
    range->last = range->first | ~mask;
    if (bits < 31) {
        range->first++;
        range->last--;
    }
    return NULL;
}

size_t lan_interfaces(LanInterface *found, size_t max)
{
    struct ifaddrs *all, *a;
    size_t n = 0;

    if (getifaddrs(&all) != 0)
        return 0;
    for (a = all; a && n < max; a = a->ifa_next) {
        const unsigned wanted = IFF_UP | IFF_RUNNING;
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_INET || !a->ifa_netmask ||
            (a->ifa_flags & wanted) != wanted || (a->ifa_flags & IFF_LOOPBACK))
            continue;
        LanInterface *lan = &found[n++];
        memset(lan, 0, sizeof *lan);
        snprintf(lan->device, sizeof lan->device, "%s", a->ifa_name);
        lan->address = ntohl(((struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr);
        lan->mask = ntohl(((struct sockaddr_in *)a->ifa_netmask)->sin_addr.s_addr);
    }
    for (a = all; a; a = a->ifa_next) {
        if (!a->ifa_addr || a->ifa_addr->sa_family != AF_PACKET)
            continue;
        const struct sockaddr_ll *link = (const void *)a->ifa_addr;
        for (size_t i = 0; i < n; i++) {
            if (link->sll_halen != 6 || strcmp(found[i].device, a->ifa_name) != 0)
                continue;
            memcpy(found[i].mac, link->sll_addr, 6);
            found[i].has_mac = true;
        }
    }
    freeifaddrs(all);
    return n;
}

bool lan_suggest(char *range, size_t size)
{
    LanInterface lans[16];
    size_t n = lan_interfaces(lans, 16), best = 0;
    Router router;

    if (n == 0)
        return false;
    if (router_find(&router))
        for (size_t i = 0; i < n; i++)
            if (strcmp(lans[i].device, router.device) == 0) {
                best = i;
                break;
            }
    uint32_t mask = lans[best].mask | 0xFFFFFF00;
    char text[LAN_ADDRESS_LEN];
    lan_address_text(lans[best].address & mask, text);
    snprintf(range, size, "%s/%d", text, __builtin_popcount(mask));
    return true;
}

bool lan_is_behind_windows(void)
{
    static const uint8_t hyper_v[3] = { 0x00, 0x15, 0x5D };
    char release[128] = "";
    Router router;

    FILE *file = fopen("/proc/sys/kernel/osrelease", "r");
    if (!file)
        return false;
    if (!fgets(release, sizeof release, file))
        release[0] = '\0';
    fclose(file);
    return strcasestr(release, "microsoft") && router_find(&router) && router.has_mac &&
           memcmp(router.mac, hyper_v, sizeof hyper_v) == 0;
}

/* ---- Neighbours ---- */

static NeighbourState neighbour_state(unsigned state)
{
    if (state & (NUD_REACHABLE | NUD_PERMANENT))
        return NEIGHBOUR_PRESENT;
    if (state & (NUD_INCOMPLETE | NUD_DELAY | NUD_PROBE))
        return NEIGHBOUR_ASKING;
    return state & NUD_STALE ? NEIGHBOUR_OLD : NEIGHBOUR_GONE;
}

static bool read_neighbour(struct nlmsghdr *message, Neighbour *neighbour)
{
    struct ndmsg *info = NLMSG_DATA(message);
    int left = (int)message->nlmsg_len - (int)NLMSG_LENGTH(sizeof *info);
    bool has_address = false;

    if (message->nlmsg_type != RTM_NEWNEIGH || left < 0 || info->ndm_family != AF_INET)
        return false;
    memset(neighbour, 0, sizeof *neighbour);
    neighbour->state = neighbour_state(info->ndm_state);
    for (struct rtattr *a = (struct rtattr *)((char *)info + NLMSG_ALIGN(sizeof *info));
         RTA_OK(a, left); a = RTA_NEXT(a, left)) {
        if (a->rta_type == NDA_DST && RTA_PAYLOAD(a) == 4) {
            uint32_t address;
            memcpy(&address, RTA_DATA(a), 4);
            neighbour->address = ntohl(address);
            has_address = true;
        } else if (a->rta_type == NDA_LLADDR && RTA_PAYLOAD(a) == 6) {
            memcpy(neighbour->mac, RTA_DATA(a), 6);
            neighbour->has_mac = true;
        }
    }
    return has_address;
}

size_t lan_neighbours(Neighbour *found, size_t max)
{
    struct {
        struct nlmsghdr header;
        struct ndmsg body;
    } ask = {
        .header = { .nlmsg_len = sizeof ask, .nlmsg_type = RTM_GETNEIGH,
                    .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP },
        .body = { .ndm_family = AF_INET },
    };
    _Alignas(struct nlmsghdr) char reply[32768];
    size_t n = 0;

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    struct timeval wait = { .tv_sec = 1 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    bool more = send(fd, &ask, sizeof ask, 0) == (ssize_t)sizeof ask;
    while (more) {
        ssize_t got = recv(fd, reply, sizeof reply, 0);
        if (got <= 0)
            break;
        size_t left = (size_t)got;
        for (struct nlmsghdr *m = (void *)reply; NLMSG_OK(m, left); m = NLMSG_NEXT(m, left)) {
            if (m->nlmsg_type == NLMSG_DONE || m->nlmsg_type == NLMSG_ERROR) {
                more = false;
                break;
            }
            Neighbour neighbour;
            if (read_neighbour(m, &neighbour) && n < max)
                found[n++] = neighbour;
        }
    }
    close(fd);
    return n;
}

/* ---- Makers ---- */

bool lan_mac_is_random(const uint8_t mac[6])
{
    return mac[0] & 0x02;
}

void lan_find_makers(MakerQuery *queries, size_t n)
{
    char line[256], prefix[13] = "";

    for (size_t i = 0; i < n; i++) {
        queries[i].maker[0] = '\0';
        queries[i].digits = 0;
    }
    FILE *file = n > 0 ? fopen("/usr/lib/udev/hwdb.d/20-OUI.hwdb", "r") : NULL;
    if (!file)
        return;
    /* Entries look like "OUI:00155D*" and then " ID_OUI_FROM_DATABASE=Microsoft".
     * Small makers share the first six digits, so the longest match counts. */
    while (fgets(line, sizeof line, file)) {
        static const char key[] = " ID_OUI_FROM_DATABASE=";
        if (sscanf(line, "OUI:%12[0-9A-F]*", prefix) == 1)
            continue;
        if (strncmp(line, key, sizeof key - 1) != 0)
            continue;
        const char *maker = line + sizeof key - 1;
        int digits = (int)strlen(prefix);
        for (size_t i = 0; i < n; i++) {
            const uint8_t *m = queries[i].mac;
            char mac[13];
            if (digits <= queries[i].digits)
                continue;
            snprintf(mac, sizeof mac, "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4],
                     m[5]);
            if (strncmp(mac, prefix, (size_t)digits) != 0)
                continue;
            queries[i].digits = digits;
            snprintf(queries[i].maker, sizeof queries[i].maker, "%.*s",
                     (int)strcspn(maker, "\r\n"), maker);
        }
    }
    fclose(file);
}
