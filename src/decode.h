/* Turns raw captured bytes into the fields the packet table shows.
 * Pure functions: no GTK, no libpcap, no global state, so it is easy to test. */
#ifndef DECODE_H
#define DECODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Link-layer types, numbered as libpcap's pcap_datalink() reports them. */
enum {
    LINK_NULL = 0,        /* BSD loopback */
    LINK_ETHERNET = 1,
    LINK_RAW = 12,        /* bare IP, e.g. tun devices */
    LINK_LINUX_SLL = 113, /* the "any" interface */
    LINK_LINUX_SLL2 = 276
};

enum {
    TCP_FIN = 0x01,
    TCP_SYN = 0x02,
    TCP_RST = 0x04,
    TCP_PSH = 0x08,
    TCP_ACK = 0x10,
    TCP_URG = 0x20
};

typedef enum {
    PROTO_UNKNOWN,
    PROTO_ARP,
    PROTO_ICMP,
    PROTO_ICMPV6,
    PROTO_TCP,
    PROTO_UDP,
    PROTO_OTHER_IP
} Protocol;

#define ADDR_LEN 46 /* longest IPv6 text form, plus the terminator */

typedef struct {
    Protocol protocol;
    char src[ADDR_LEN];
    char dst[ADDR_LEN];
    bool has_ports;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    /* For an ICMP "unreachable" message about a TCP packet: who that packet was
     * for. rejected_port is 0 when there is no such information. */
    char rejected_addr[ADDR_LEN];
    uint16_t rejected_src_port;
    uint16_t rejected_port;
    /* For ARP: the hardware address that src says it has. */
    bool has_arp_mac;
    uint8_t arp_mac[6];
    bool arp_is_answer; /* and not a question */
    /* Which device on the same cable or Wi-Fi sent the packet. */
    bool has_link_mac;
    uint8_t link_mac[6];
    bool has_icmp;
    uint8_t icmp_type, icmp_code;
    /* What TCP, UDP or ICMP carries. The offset counts from the start of the packet. */
    uint32_t tcp_seq;
    uint32_t payload_offset;
    uint32_t payload_length;
    bool truncated; /* the bytes ended before a header did */
    char summary[128];
} PacketInfo;

/* Never reads past data[caplen - 1]. Always fills *out; anything it cannot
 * understand comes back as PROTO_UNKNOWN with a summary saying why. */
void decode_packet(int link_type, const uint8_t *data, size_t caplen, PacketInfo *out);

const char *protocol_name(Protocol protocol);

/* True for link types that decode_packet() understands. */
bool decode_supports_link(int link_type);

#endif
