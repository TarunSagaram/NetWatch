/* Decoder tests. Every packet is copied into a buffer of its exact size, so
 * AddressSanitizer reports any read past the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/decode.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static PacketInfo decode(int link, const uint8_t *data, size_t n)
{
    PacketInfo info;
    uint8_t *exact = malloc(n ? n : 1);
    memcpy(exact, data, n);
    decode_packet(link, n ? exact : exact + 1, n, &info);
    free(exact);
    return info;
}

#define ETH(type) 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, (type) >> 8, (type) & 0xFF
#define IP4(proto, len) \
    0x45, 0, 0, len, 0, 0, 0, 0, 64, proto, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2
#define TCP_SYNACK 0, 80, 0xC0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x12, 0, 0, 0, 0, 0, 0
#define IP6(next, len) \
    0x60, 0, 0, 0, 0, len, next, 64, \
    0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, \
    0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2

static const uint8_t tcp4[] = {ETH(0x0800), IP4(6, 40), TCP_SYNACK};
static const uint8_t vlan4[] = {ETH(0x8100), 0, 5, 8, 0, IP4(6, 40), TCP_SYNACK};
static const uint8_t sll4[] = {0, 0, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0, 8, 0, IP4(6, 40), TCP_SYNACK};
static const uint8_t sll2_4[] = {8, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 6, 1, 2, 3, 4, 5, 6, 0, 0,
                                 IP4(6, 40), TCP_SYNACK};
static const uint8_t raw4[] = {IP4(6, 40), TCP_SYNACK};
static const uint8_t null4[] = {2, 0, 0, 0, IP4(6, 40), TCP_SYNACK};
static const uint8_t tcp6[] = {ETH(0x86DD), IP6(6, 20), TCP_SYNACK};
/* hop-by-hop options, then a first fragment, then TCP */
static const uint8_t ext6[] = {ETH(0x86DD), IP6(0, 36), 44, 0, 0, 0, 0, 0, 0, 0,
                               6, 0, 0, 1, 0, 0, 0, 0, TCP_SYNACK};
static const uint8_t udp4[] = {ETH(0x0800), IP4(17, 28), 0xC0, 0, 0, 53, 0, 8, 0, 0};
static const uint8_t arp[] = {ETH(0x0806), 0, 1, 8, 0, 6, 4, 0, 1, 1, 2, 3, 4, 5, 6,
                              10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2};

static void check_tcp(int link, const uint8_t *data, size_t n, const char *src, const char *dst)
{
    PacketInfo p = decode(link, data, n);
    CHECK(p.protocol == PROTO_TCP);
    CHECK(!strcmp(p.src, src));
    CHECK(!strcmp(p.dst, dst));
    CHECK(p.has_ports && p.src_port == 80 && p.dst_port == 49153);
    CHECK(p.tcp_flags == (TCP_SYN | TCP_ACK));
    CHECK(!p.truncated);
    /* Every shorter version must be flagged, never misread. */
    for (size_t cut = 0; cut < n; cut++) {
        PacketInfo q = decode(link, data, cut);
        CHECK(q.truncated && !q.has_ports);
    }
}

int main(void)
{
    /* The original sniffer printed the source address in both places. */
    check_tcp(LINK_ETHERNET, tcp4, sizeof tcp4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_ETHERNET, vlan4, sizeof vlan4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_LINUX_SLL, sll4, sizeof sll4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_LINUX_SLL2, sll2_4, sizeof sll2_4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_RAW, raw4, sizeof raw4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_NULL, null4, sizeof null4, "10.0.0.1", "10.0.0.2");
    check_tcp(LINK_ETHERNET, tcp6, sizeof tcp6, "2001:db8::1", "2001:db8::2");
    check_tcp(LINK_ETHERNET, ext6, sizeof ext6, "2001:db8::1", "2001:db8::2");

    PacketInfo p = decode(LINK_ETHERNET, udp4, sizeof udp4);
    CHECK(p.protocol == PROTO_UDP && p.src_port == 49152 && p.dst_port == 53);

    p = decode(LINK_ETHERNET, arp, sizeof arp);
    CHECK(p.protocol == PROTO_ARP);
    CHECK(p.has_arp_mac && !memcmp(p.arp_mac, arp + 22, 6) && !p.arp_is_answer);
    CHECK(p.has_link_mac && !memcmp(p.link_mac, arp + 6, 6));
    CHECK(!strcmp(p.summary, "Who has 10.0.0.2? Tell 10.0.0.1"));

    static const uint8_t rejected[] = {ETH(0x0800), IP4(1, 56), 3, 3, 0, 0, 0, 0, 0, 0,
                                       IP4(6, 40), 0xC0, 1, 0, 80, 0, 0, 0, 0};
    p = decode(LINK_ETHERNET, rejected, sizeof rejected);
    CHECK(p.protocol == PROTO_ICMP && p.rejected_port == 80 && p.rejected_src_port == 49153);
    CHECK(!strcmp(p.rejected_addr, "10.0.0.2"));
    for (size_t cut = 0; cut < sizeof rejected; cut++)
        decode(LINK_ETHERNET, rejected, cut);

    /* A later fragment has no TCP header, so its bytes must not become ports. */
    uint8_t frag[sizeof tcp4];
    memcpy(frag, tcp4, sizeof frag);
    frag[14 + 7] = 10;
    p = decode(LINK_ETHERNET, frag, sizeof frag);
    CHECK(!p.has_ports && !strcmp(p.dst, "10.0.0.2"));

    p = decode(9999, tcp4, sizeof tcp4);
    CHECK(p.protocol == PROTO_UNKNOWN && !decode_supports_link(9999));

    /* Random damage to valid packets: must never crash or overread. */
    static const int links[] = {LINK_NULL, LINK_ETHERNET, LINK_RAW, LINK_LINUX_SLL, LINK_LINUX_SLL2};
    srand(1);
    for (int i = 0; i < 300000; i++) {
        uint8_t noise[sizeof ext6];
        memcpy(noise, ext6, sizeof noise);
        for (int k = rand() % 12; k > 0; k--)
            noise[rand() % sizeof noise] = (uint8_t)rand();
        p = decode(links[rand() % 5], noise, (size_t)rand() % (sizeof noise + 1));
        CHECK(memchr(p.summary, 0, sizeof p.summary) != NULL);
    }

    if (!failures)
        puts("decode: all tests passed");
    return failures != 0;
}
