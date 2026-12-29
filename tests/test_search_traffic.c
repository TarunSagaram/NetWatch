/* Tests of telling a search's own packets from those of others. */
#include <stdio.h>
#include <string.h>

#include "../src/attack_watch.h"
#include "../src/discover.h"
#include "../src/names.h"
#include "../src/search_traffic.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

#define ME "192.168.1.10"
#define TV "192.168.1.40"
#define ELSEWHERE "192.168.2.40"

static const SearchTraffic search = {
    .range = { 0xC0A80101, 0xC0A801FE }, .own = { 0xC0A8010A }, .n_own = 1,
};

static PacketInfo packet(Protocol protocol, const char *src, int sport, const char *dst, int dport)
{
    PacketInfo p = { .protocol = protocol, .has_ports = protocol != PROTO_ICMP };
    snprintf(p.src, sizeof p.src, "%s", src);
    snprintf(p.dst, sizeof p.dst, "%s", dst);
    p.src_port = (uint16_t)sport;
    p.dst_port = (uint16_t)dport;
    return p;
}

static bool tcp(const char *src, int sport, const char *dst, int dport, uint8_t flags)
{
    PacketInfo p = packet(PROTO_TCP, src, sport, dst, dport);
    p.tcp_flags = flags;
    return search_traffic_has(&search, &p, NULL);
}

static bool udp(const char *src, int sport, const char *dst, int dport, const void *data,
                size_t length)
{
    PacketInfo p = packet(PROTO_UDP, src, sport, dst, dport);
    p.payload_length = (uint32_t)length;
    return search_traffic_has(&search, &p, data);
}

static bool icmp(const char *src, const char *dst, uint8_t type)
{
    PacketInfo p = packet(PROTO_ICMP, src, 0, dst, 0);
    p.has_icmp = true;
    p.icmp_type = type;
    return search_traffic_has(&search, &p, NULL);
}

static void test_connections(void)
{
    for (int i = 0; i < DEVICE_PORTS; i++) {
        CHECK(tcp(ME, 50000, TV, discover_ports[i], TCP_SYN));
        CHECK(tcp(TV, discover_ports[i], ME, 50000, TCP_SYN | TCP_ACK));
        CHECK(tcp(TV, discover_ports[i], ME, 50000, TCP_RST | TCP_ACK));
        /* Someone who connects to this computer is not answering, whatever the port. */
        CHECK(!tcp(TV, 50000, ME, discover_ports[i], TCP_SYN));
        CHECK(!tcp(TV, discover_ports[i], ME, discover_ports[i], TCP_SYN));
    }
    CHECK(tcp("127.0.0.1", 50000, ME, 22, TCP_SYN)); /* it finds itself too */
    CHECK(!tcp(ME, 50000, TV, 1234, TCP_SYN));
    CHECK(!tcp(ME, 50000, ELSEWHERE, 22, TCP_SYN));
    CHECK(!tcp(ELSEWHERE, 22, ME, 50000, TCP_SYN | TCP_ACK));
    CHECK(!tcp("192.168.1.66", 50000, TV, 22, TCP_SYN));
    CHECK(!tcp("fe80::1", 50000, "fe80::2", 22, TCP_SYN));
    CHECK(!tcp("", 50000, "", 22, TCP_SYN));
}

static void test_messages(void)
{
    uint8_t name[NAMES_PACKET];
    size_t n = names_ask_reverse(name, 1, 0xC0A80128);
    CHECK(udp(ME, 50000, "8.8.8.8", 53, name, n));
    CHECK(udp("8.8.8.8", 53, ME, 50000, name, n));
    CHECK(udp(ME, 50000, "224.0.0.251", 5353, name, n));
    CHECK(udp(TV, 5353, ME, 50000, name, n));
    CHECK(!udp(TV, 5353, "224.0.0.251", 5353, name, n));
    CHECK(!udp(ME, 50000, "8.8.8.8", 53, "example", 7)); /* an ordinary look-up */
    CHECK(!udp(ME, 50000, "8.8.8.8", 53, name, 0));
    CHECK(!udp(TV, 50000, ME, 53, name, n));

    CHECK(udp(ME, 50000, TV, 137, "", 0));
    CHECK(udp(TV, 137, ME, 50000, "", 0));
    CHECK(!udp(TV, 50000, ME, 137, "", 0));
    CHECK(udp(ME, 50000, TV, 9, "", 0));
    CHECK(!udp(ME, 50000, TV, 9, "x", 1));
    CHECK(!udp(TV, 50000, ME, 9, "", 0));

    CHECK(icmp(TV, ME, 3));
    CHECK(!icmp(TV, ME, 8)); /* a ping */
    CHECK(!icmp(ELSEWHERE, ME, 3));
}

static bool from_search(const PacketInfo *info, const uint8_t *data, void *user)
{
    return search_traffic_has(user, info, data);
}

/* The same rule, for the same two addresses, set off by the search and by others. */
static void test_alerts(void)
{
    char text[512];
    SearchTraffic copy = search;
    AttackWatch *w = attack_watch_new();
    attack_watch_set_rules(w, rules_read("alert tcp any any <> any 22 (msg:\"SSH\"; sid:1000001;)"));
    attack_watch_set_search(w, from_search, &copy);

    PacketInfo asked = packet(PROTO_TCP, TV, 22, ME, 50000),
               attack = packet(PROTO_TCP, TV, 50000, ME, 22);
    asked.tcp_flags = TCP_RST | TCP_ACK;
    attack.tcp_flags = TCP_SYN;
    for (int i = 0; i < 3; i++) {
        attack_watch_packet(w, &asked, NULL, (struct timeval){ 1000 + i, 0 });
        attack_watch_packet(w, &attack, NULL, (struct timeval){ 1000 + i, 1 });
    }
    CHECK(attack_watch_count(w) == 2);
    const Alert *own = attack_watch_alert(w, 0), *other = attack_watch_alert(w, 1);
    CHECK(own->by_search && own->count == 3 && !other->by_search && other->count == 3);
    alert_detail(own, text, sizeof text);
    CHECK(strstr(text, "A search on the Map page set this off."));
    alert_detail(other, text, sizeof text);
    CHECK(!strstr(text, "Map page"));

    /* After the search, the same packets are someone else's. */
    attack_watch_set_search(w, NULL, NULL);
    attack_watch_packet(w, &asked, NULL, (struct timeval){ 1004, 0 });
    CHECK(own->count == 3 && other->count == 4);

    /* A search meets many devices. That is no reason to speak of faked addresses. */
    attack_watch_set_search(w, from_search, &copy);
    for (int i = 1; i < 40; i++) {
        PacketInfo p = packet(PROTO_TCP, ME, 50000, "", 22);
        snprintf(p.dst, sizeof p.dst, "192.168.1.%d", 100 + i);
        p.tcp_flags = TCP_SYN;
        attack_watch_packet(w, &p, NULL, (struct timeval){ 1005, 0 });
    }
    CHECK(attack_watch_count(w) == 2 + RULE_PAIRS); /* the last one is shared */
    const Alert *shared = attack_watch_alert(w, attack_watch_count(w) - 1);
    CHECK(shared->by_search && !shared->source[0]);
    alert_detail(shared, text, sizeof text);
    CHECK(!strcmp(text, "Between this computer and many other addresses, to port 22. Your rule "
                        "1000001 matched 30 times. A search on the Map page set this off."));
    attack_watch_free(w);
}

int main(void)
{
    test_connections();
    test_messages();
    test_alerts();
    if (!failures)
        puts("search_traffic: all tests passed");
    return failures != 0;
}
