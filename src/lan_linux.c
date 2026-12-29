/* What Linux knows about the local network. */
#include "lan.h"

#include "router.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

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

bool lan_is_own_address(const char *address)
{
    struct ifaddrs *all, *a;
    bool found = false;

    if (getifaddrs(&all) != 0)
        return false;
    for (a = all; a && !found; a = a->ifa_next) {
        char text[INET6_ADDRSTRLEN];
        if (!a->ifa_addr)
            continue;
        if (a->ifa_addr->sa_family == AF_INET)
            inet_ntop(AF_INET, &((struct sockaddr_in *)a->ifa_addr)->sin_addr, text, sizeof text);
        else if (a->ifa_addr->sa_family == AF_INET6)
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)a->ifa_addr)->sin6_addr, text,
                      sizeof text);
        else
            continue;
        found = strcmp(text, address) == 0;
    }
    freeifaddrs(all);
    return found;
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

uint32_t lan_name_server(void)
{
    char line[256], text[LAN_ADDRESS_LEN];
    struct in_addr in;
    uint32_t found = 0;
    FILE *file = fopen("/etc/resolv.conf", "r");
    while (file && !found && fgets(line, sizeof line, file))
        if (sscanf(line, "nameserver %15s", text) == 1 && inet_pton(AF_INET, text, &in) == 1)
            found = ntohl(in.s_addr);
    if (file)
        fclose(file);
    return found;
}

FILE *lan_open_makers(void)
{
    return fopen("/usr/lib/udev/hwdb.d/20-OUI.hwdb", "r");
}
