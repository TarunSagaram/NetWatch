#include "decode.h"
#include "net.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define ETHERTYPE_IPV4_ 0x0800
#define ETHERTYPE_ARP_ 0x0806
#define ETHERTYPE_VLAN_ 0x8100
#define ETHERTYPE_QINQ_ 0x88A8
#define ETHERTYPE_IPV6_ 0x86DD

/* The unread part of a packet. All reads are bounds-checked through it. */
typedef struct {
    const uint8_t *p;
    size_t left;
    const uint8_t *packet; /* where the whole packet starts */
} Bytes;

static bool skip(Bytes *b, size_t n)
{
    if (b->left < n)
        return false;
    b->p += n;
    b->left -= n;
    return true;
}

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)be16(p) << 16 | be16(p + 2);
}

static void set_payload(Bytes b, size_t header, PacketInfo *out)
{
    if (!skip(&b, header))
        return;
    out->payload_offset = (uint32_t)(b.p - b.packet);
    out->payload_length = (uint32_t)b.left;
}

static void summarize(PacketInfo *out, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void summarize(PacketInfo *out, const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vsnprintf(out->summary, sizeof out->summary, fmt, args);
    va_end(args);
}

static void cut_short(PacketInfo *out, const char *header)
{
    out->truncated = true;
    summarize(out, "Packet ends inside the %s header", header);
}

const char *protocol_name(Protocol protocol)
{
    switch (protocol) {
    case PROTO_ARP: return "ARP";
    case PROTO_ICMP: return "ICMP";
    case PROTO_ICMPV6: return "ICMPv6";
    case PROTO_TCP: return "TCP";
    case PROTO_UDP: return "UDP";
    case PROTO_OTHER_IP: return "IP";
    case PROTO_UNKNOWN: break;
    }
    return "Unknown";
}

static void decode_tcp(Bytes b, PacketInfo *out)
{
    static const struct { uint8_t bit; const char *name; } names[] = {
        {TCP_SYN, "SYN"}, {TCP_FIN, "FIN"}, {TCP_RST, "RST"},
        {TCP_PSH, "PSH"}, {TCP_ACK, "ACK"}, {TCP_URG, "URG"},
    };
    char flags[32] = "";

    out->protocol = PROTO_TCP;
    if (b.left < 20) {
        cut_short(out, "TCP");
        return;
    }
    out->has_ports = true;
    out->src_port = be16(b.p);
    out->dst_port = be16(b.p + 2);
    out->tcp_flags = b.p[13] & 0x3F;
    out->tcp_seq = be32(b.p + 4);
    if (b.p[12] >> 4 >= 5)
        set_payload(b, (size_t)(b.p[12] >> 4) * 4, out);
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (!(out->tcp_flags & names[i].bit))
            continue;
        if (flags[0])
            strcat(flags, ", ");
        strcat(flags, names[i].name);
    }
    summarize(out, "%u \xE2\x86\x92 %u [%s]", out->src_port, out->dst_port,
              flags[0] ? flags : "no flags");
}

static void decode_udp(Bytes b, PacketInfo *out)
{
    out->protocol = PROTO_UDP;
    if (b.left < 8) {
        cut_short(out, "UDP");
        return;
    }
    out->has_ports = true;
    out->src_port = be16(b.p);
    out->dst_port = be16(b.p + 2);
    set_payload(b, 8, out);
    summarize(out, "%u \xE2\x86\x92 %u", out->src_port, out->dst_port);
}

/* An unreachable message quotes the start of the packet that was refused. */
static void decode_rejected_tcp(Bytes b, PacketInfo *out, bool v6)
{
    size_t header;

    if (!skip(&b, 8) || b.left < (v6 ? 40u : 20u))
        return;
    if (v6) {
        header = 40;
        if (b.p[0] >> 4 != 6 || b.p[6] != 6)
            return;
    } else {
        header = (size_t)(b.p[0] & 0x0F) * 4;
        if (b.p[0] >> 4 != 4 || header < 20 || b.p[9] != 6)
            return;
    }
    if (b.left < header + 4)
        return;
    inet_ntop(v6 ? AF_INET6 : AF_INET, b.p + (v6 ? 24 : 16), out->rejected_addr,
              sizeof out->rejected_addr);
    out->rejected_src_port = be16(b.p + header);
    out->rejected_port = be16(b.p + header + 2);
}

static void decode_icmp(Bytes b, PacketInfo *out, bool v6)
{
    const char *name = NULL;

    out->protocol = v6 ? PROTO_ICMPV6 : PROTO_ICMP;
    if (b.left < 4) {
        cut_short(out, "ICMP");
        return;
    }
    uint8_t type = b.p[0], code = b.p[1];
    out->has_icmp = true;
    out->icmp_type = type;
    out->icmp_code = code;
    set_payload(b, v6 ? 4 : 8, out);
    if (type == (v6 ? 1 : 3))
        decode_rejected_tcp(b, out, v6);
    if (v6) {
        switch (type) {
        case 1: name = code == 4 ? "Port unreachable" : "Destination unreachable"; break;
        case 3: name = "Time exceeded"; break;
        case 128: name = "Echo request"; break;
        case 129: name = "Echo reply"; break;
        case 133: name = "Router solicitation"; break;
        case 134: name = "Router advertisement"; break;
        case 135: name = "Neighbor solicitation"; break;
        case 136: name = "Neighbor advertisement"; break;
        }
    } else {
        switch (type) {
        case 0: name = "Echo reply"; break;
        case 3: name = code == 3 ? "Port unreachable" : "Destination unreachable"; break;
        case 5: name = "Redirect"; break;
        case 8: name = "Echo request"; break;
        case 11: name = "Time exceeded"; break;
        }
    }
    if (name)
        summarize(out, "%s", name);
    else
        summarize(out, "Type %u, code %u", type, code);
}

static void decode_transport(uint8_t proto, Bytes b, PacketInfo *out)
{
    switch (proto) {
    case 1: decode_icmp(b, out, false); break;
    case 6: decode_tcp(b, out); break;
    case 17: decode_udp(b, out); break;
    case 58: decode_icmp(b, out, true); break;
    default:
        out->protocol = PROTO_OTHER_IP;
        summarize(out, "IP protocol %u", proto);
    }
}

static void decode_ipv4(Bytes b, PacketInfo *out)
{
    out->protocol = PROTO_OTHER_IP;
    if (b.left < 20) {
        cut_short(out, "IPv4");
        return;
    }
    size_t header = (size_t)(b.p[0] & 0x0F) * 4;
    size_t total = be16(b.p + 2);
    uint8_t proto = b.p[9];
    bool later_fragment = (be16(b.p + 6) & 0x1FFF) != 0;

    if (b.p[0] >> 4 != 4 || header < 20) {
        summarize(out, "Malformed IPv4 header");
        return;
    }
    inet_ntop(AF_INET, b.p + 12, out->src, sizeof out->src);
    inet_ntop(AF_INET, b.p + 16, out->dst, sizeof out->dst);
    /* Drop Ethernet padding. total is 0 when the network card splits packets. */
    if (total >= header && total < b.left)
        b.left = total;
    if (!skip(&b, header)) {
        cut_short(out, "IPv4");
        return;
    }
    if (later_fragment) {
        summarize(out, "Fragment, IP protocol %u", proto);
        return;
    }
    decode_transport(proto, b, out);
}

static void decode_ipv6(Bytes b, PacketInfo *out)
{
    out->protocol = PROTO_OTHER_IP;
    if (b.left < 40) {
        cut_short(out, "IPv6");
        return;
    }
    if (b.p[0] >> 4 != 6) {
        summarize(out, "Malformed IPv6 header");
        return;
    }
    size_t payload = be16(b.p + 4);
    uint8_t next = b.p[6];
    inet_ntop(AF_INET6, b.p + 8, out->src, sizeof out->src);
    inet_ntop(AF_INET6, b.p + 24, out->dst, sizeof out->dst);
    skip(&b, 40);
    if (payload && payload < b.left)
        b.left = payload;

    /* Extension headers sit between the IPv6 header and TCP, UDP or ICMPv6.
     * Each one takes at least 8 bytes, so this loop always ends. */
    while (next == 0 || next == 43 || next == 44 || next == 60) {
        if (b.left < 8) {
            cut_short(out, "IPv6 extension");
            return;
        }
        uint8_t following = b.p[0];
        size_t length = next == 44 ? 8 : ((size_t)b.p[1] + 1) * 8;
        bool later_fragment = next == 44 && (be16(b.p + 2) & 0xFFF8) != 0;
        if (!skip(&b, length)) {
            cut_short(out, "IPv6 extension");
            return;
        }
        next = following;
        if (later_fragment) {
            summarize(out, "Fragment, IP protocol %u", next);
            return;
        }
    }
    if (next == 59) {
        summarize(out, "No payload");
        return;
    }
    decode_transport(next, b, out);
}

static void decode_arp(Bytes b, PacketInfo *out)
{
    out->protocol = PROTO_ARP;
    if (b.left < 28) {
        cut_short(out, "ARP");
        return;
    }
    if (be16(b.p + 2) != ETHERTYPE_IPV4_ || b.p[4] != 6 || b.p[5] != 4) {
        summarize(out, "ARP for a network other than IPv4");
        return;
    }
    inet_ntop(AF_INET, b.p + 14, out->src, sizeof out->src);
    inet_ntop(AF_INET, b.p + 24, out->dst, sizeof out->dst);
    out->has_arp_mac = true;
    memcpy(out->arp_mac, b.p + 8, sizeof out->arp_mac);
    out->arp_is_answer = be16(b.p + 6) == 2;
    if (be16(b.p + 6) == 1)
        summarize(out, "Who has %s? Tell %s", out->dst, out->src);
    else
        summarize(out, "%s is at %02x:%02x:%02x:%02x:%02x:%02x", out->src,
                  b.p[8], b.p[9], b.p[10], b.p[11], b.p[12], b.p[13]);
}

static void decode_ethertype(uint16_t type, Bytes b, PacketInfo *out)
{
    while (type == ETHERTYPE_VLAN_ || type == ETHERTYPE_QINQ_) {
        if (b.left < 4) {
            cut_short(out, "VLAN");
            return;
        }
        type = be16(b.p + 2);
        skip(&b, 4);
    }
    switch (type) {
    case ETHERTYPE_IPV4_: decode_ipv4(b, out); break;
    case ETHERTYPE_IPV6_: decode_ipv6(b, out); break;
    case ETHERTYPE_ARP_: decode_arp(b, out); break;
    default: summarize(out, "EtherType 0x%04x", type);
    }
}

static void decode_bare_ip(Bytes b, PacketInfo *out)
{
    if (b.left < 1)
        cut_short(out, "IP");
    else if (b.p[0] >> 4 == 6)
        decode_ipv6(b, out);
    else
        decode_ipv4(b, out);
}

bool decode_supports_link(int link_type)
{
    return link_type == LINK_NULL || link_type == LINK_ETHERNET || link_type == LINK_RAW ||
           link_type == LINK_LINUX_SLL || link_type == LINK_LINUX_SLL2;
}

void decode_packet(int link_type, const uint8_t *data, size_t caplen, PacketInfo *out)
{
    Bytes b = {data, caplen, data};
    size_t header, type_at, mac_at;

    memset(out, 0, sizeof *out);
    switch (link_type) {
    case LINK_ETHERNET: header = 14; type_at = 12; mac_at = 6; break;
    case LINK_LINUX_SLL: header = 16; type_at = 14; mac_at = 6; break;
    case LINK_LINUX_SLL2: header = 20; type_at = 0; mac_at = 12; break;
    case LINK_RAW:
        decode_bare_ip(b, out);
        return;
    case LINK_NULL:
        if (skip(&b, 4))
            decode_bare_ip(b, out);
        else
            cut_short(out, "loopback");
        return;
    default:
        summarize(out, "Unsupported link type %d", link_type);
        return;
    }
    if (b.left < header) {
        cut_short(out, "link");
        return;
    }
    /* The "any" formats also say how long the hardware address is. */
    out->has_link_mac = link_type == LINK_ETHERNET ||
                        (link_type == LINK_LINUX_SLL ? be16(b.p + 4) : b.p[11]) == 6;
    if (out->has_link_mac)
        memcpy(out->link_mac, b.p + mac_at, sizeof out->link_mac);
    uint16_t type = be16(b.p + type_at);
    skip(&b, header);
    decode_ethertype(type, b, out);
}
