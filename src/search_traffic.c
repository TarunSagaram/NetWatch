#include "net.h" /* first, because Windows needs its socket header early */

#include "search_traffic.h"

#include "discover.h"

#include <string.h>

#define PORT_DISCARD 9
#define PORT_DNS 53
#define PORT_NETBIOS 137
#define PORT_MDNS 5353
#define ICMP_UNREACHABLE 3

void search_traffic_begin(SearchTraffic *search, const AddressRange *range)
{
    LanInterface lans[sizeof search->own / sizeof search->own[0]];
    search->range = *range;
    search->n_own = lan_interfaces(lans, sizeof lans / sizeof lans[0]);
    for (size_t i = 0; i < search->n_own; i++)
        search->own[i] = lans[i].address;
}

static bool is_own(const SearchTraffic *search, uint32_t address)
{
    if (address >> 24 == 127)
        return true;
    for (size_t i = 0; i < search->n_own; i++)
        if (search->own[i] == address)
            return true;
    return false;
}

static bool is_searched(const SearchTraffic *search, uint32_t address)
{
    return address >= search->range.first && address <= search->range.last;
}

static bool is_checked_port(uint16_t port)
{
    for (int i = 0; i < DEVICE_PORTS; i++)
        if (discover_ports[i] == port)
            return true;
    return false;
}

/* A question about the name of an address, or the answer, which repeats it. */
static bool is_about_address(const PacketInfo *info, const uint8_t *data)
{
    static const char zone[] = "\7in-addr\4arpa";
    const size_t n = sizeof zone - 1;
    for (size_t i = 0; i + n <= info->payload_length; i++)
        if (memcmp(data + info->payload_offset + i, zone, n) == 0)
            return true;
    return false;
}

bool search_traffic_has(const SearchTraffic *search, const PacketInfo *info,
                        const uint8_t *data)
{
    struct in_addr in;
    if (inet_pton(AF_INET, info->src, &in) != 1)
        return false;
    uint32_t from = ntohl(in.s_addr);
    if (inet_pton(AF_INET, info->dst, &in) != 1)
        return false;
    uint32_t to = ntohl(in.s_addr);
    bool asks = is_own(search, from) && is_searched(search, to);
    bool answers = is_own(search, to) && is_searched(search, from);

    switch (info->protocol) {
    case PROTO_TCP: {
        bool opens = (info->tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN;
        return (asks && is_checked_port(info->dst_port)) ||
               (answers && !opens && is_checked_port(info->src_port));
    }
    case PROTO_UDP:
        if ((asks && info->dst_port == PORT_NETBIOS) ||
            (answers && info->src_port == PORT_NETBIOS) ||
            (asks && info->dst_port == PORT_DISCARD && info->payload_length == 0))
            return true;
        /* The name server can be anywhere, and mDNS questions go to a group. */
        return ((is_own(search, from) &&
                 (info->dst_port == PORT_DNS || info->dst_port == PORT_MDNS)) ||
                (is_own(search, to) &&
                 (info->src_port == PORT_DNS || info->src_port == PORT_MDNS))) &&
               is_about_address(info, data);
    case PROTO_ICMP:
        return answers && info->has_icmp && info->icmp_type == ICMP_UNREACHABLE;
    default:
        return false;
    }
}
