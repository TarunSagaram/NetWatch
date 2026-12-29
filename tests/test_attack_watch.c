#include <stdio.h>
#include <string.h>

#include "../src/attack_watch.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static const char *const me = "10.0.0.1", *const them = "10.0.0.66";

/* ms counts from an arbitrary moment. */
static void tcp(AttackWatch *w, const char *src, int sport, const char *dst, int dport,
                uint8_t flags, long ms)
{
    PacketInfo p = {.protocol = PROTO_TCP, .has_ports = true, .tcp_flags = flags};
    snprintf(p.src, sizeof p.src, "%s", src);
    snprintf(p.dst, sizeof p.dst, "%s", dst);
    p.src_port = (uint16_t)sport;
    p.dst_port = (uint16_t)dport;
    attack_watch_packet(w, &p, NULL, (struct timeval){1000 + ms / 1000, ms % 1000 * 1000});
}

static void arp(AttackWatch *w, const char *src, uint8_t last_byte, long ms)
{
    PacketInfo p = {.protocol = PROTO_ARP, .has_arp_mac = true,
                    .arp_mac = {2, 0, 0, 0, 0, last_byte}};
    snprintf(p.src, sizeof p.src, "%s", src);
    attack_watch_packet(w, &p, NULL, (struct timeval){1000 + ms / 1000, ms % 1000 * 1000});
}

static void test_scan(uint8_t flags, const char *from, const char *to)
{
    AttackWatch *w = attack_watch_new();
    for (int i = 0; i < SCAN_PORTS - 1; i++)
        tcp(w, from, 50000 + i, to, 1 + i, flags, i * 10);
    tcp(w, from, 50001, to, 1, flags, 300); /* a repeat is not a new port */
    CHECK(attack_watch_count(w) == 0);
    tcp(w, from, 50001, to, 443, flags, 400);
    CHECK(attack_watch_count(w) == 1);
    for (int port = 1; port <= 65535; port++)
        tcp(w, from, 50000, to, port, flags, 500 + port / 50);
    CHECK(attack_watch_count(w) == 1);
    const Alert *a = attack_watch_alert(w, 0);
    CHECK(a->kind == ALERT_SCAN && a->count == 65535);
    CHECK(!strcmp(a->source, from) && !strcmp(a->target, to));
    CHECK(a->first.tv_sec == 1000 && a->first.tv_usec == 10000); /* port 1 was refreshed */

    /* Visiting a known port keeps nothing alive; a scan much later is a new alert. */
    for (int i = 0; i < 100; i++)
        tcp(w, from, 50000, to, 22, flags, 100000 + i);
    CHECK(attack_watch_count(w) == 1);
    for (int port = 1; port <= SCAN_PORTS; port++)
        tcp(w, from, 50000, to, port, flags, 200000 + port);
    CHECK(attack_watch_count(w) == 2);
    CHECK(attack_watch_alert(w, 1)->id != attack_watch_alert(w, 0)->id);
    attack_watch_free(w);
}

static void test_normal_traffic(void)
{
    AttackWatch *w = attack_watch_new();
    char server[ADDR_LEN];

    /* A browser: many servers, many connections, two ports, and full handshakes. */
    for (int i = 0; i < 2000; i++) {
        int port = i % 2 ? 443 : 80;
        snprintf(server, sizeof server, "93.184.%d.%d", i % 7, i % 250);
        tcp(w, me, 30000 + i, server, port, TCP_SYN, i * 20);
        tcp(w, server, port, me, 30000 + i, TCP_SYN | TCP_ACK, i * 20 + 5);
        tcp(w, me, 30000 + i, server, port, TCP_ACK, i * 20 + 6);
        tcp(w, server, port, me, 30000 + i, TCP_FIN | TCP_ACK, i * 20 + 9);
    }
    CHECK(attack_watch_count(w) == 0);

    /* A target's own replies to a scan go to many ports, but are not a scan. */
    for (int i = 0; i < 500; i++) {
        tcp(w, them, 80, me, 1000 + i, TCP_RST | TCP_ACK, 50000 + i);
        tcp(w, them, 80, me, 1000 + i, TCP_RST, 50000 + i);
    }
    CHECK(attack_watch_count(w) == 0);

    /* 19 ports, then more only once those are too old to count. */
    for (int round = 0; round < 5; round++)
        for (int i = 0; i < SCAN_PORTS - 1; i++)
            tcp(w, them, 5000, me, 100 * round + i + 1, TCP_SYN, 60000 + round * 11000 + i);
    CHECK(attack_watch_count(w) == 0);

    /* A busy service just under the limit. */
    for (int i = 0; i < 10000; i++)
        tcp(w, them, i, me, 8080, TCP_SYN, 200000 + i * 11);
    CHECK(attack_watch_count(w) == 0);
    attack_watch_free(w);
}

static void test_flood(void)
{
    AttackWatch *w = attack_watch_new();
    char text[512], address[ADDR_LEN];

    tcp(w, "10.0.0.7", 1, me, 80, TCP_SYN, 0); /* an earlier, innocent visitor */
    for (int i = 0; i < 3000; i++)
        tcp(w, them, i, me, 80, TCP_SYN, 60000 + i);
    CHECK(attack_watch_count(w) == 1);
    const Alert *a = attack_watch_alert(w, 0);
    CHECK(a->kind == ALERT_FLOOD && a->port == 80 && a->count == 3000 && a->sources == 1);
    alert_title(a, text, sizeof text);
    CHECK(!strcmp(text, "Connection flood on port 80"));
    alert_detail(a, text, sizeof text);
    CHECK(strstr(text, "all from 10.0.0.66"));

    /* Faked senders, while a slow scan runs. The flood must not hide the scan. */
    for (int i = 0; i < 100000; i++) {
        snprintf(address, sizeof address, "11.%d.%d.%d", i >> 16, i >> 8 & 255, i & 255);
        tcp(w, address, 1234, me, 443, TCP_SYN, 120000 + i / 10);
        if (i % 4500 == 0)
            tcp(w, them, 1234, me, 1 + i / 4500, TCP_SYN, 120000 + i / 10);
    }
    CHECK(attack_watch_count(w) == 3);
    a = attack_watch_alert(w, 1);
    CHECK(a->kind == ALERT_FLOOD && a->port == 443 && a->count == 100000);
    CHECK(a->sources == FLOOD_SOURCES);
    alert_detail(a, text, sizeof text);
    CHECK(strstr(text, "256 or more addresses"));
    CHECK(attack_watch_alert(w, 2)->kind == ALERT_SCAN);
    attack_watch_free(w);
}

static void test_router(void)
{
    static const uint8_t real[MAC_LEN] = {2, 0, 0, 0, 0, 1};
    AttackWatch *w = attack_watch_new();
    char text[512];

    arp(w, "10.0.0.254", 9, 0); /* no router is set yet */
    attack_watch_set_router(w, "10.0.0.254", real);
    arp(w, "10.0.0.254", 1, 10);
    arp(w, "10.0.0.66", 9, 20); /* other machines may be anyone */
    CHECK(attack_watch_count(w) == 0);
    for (int i = 0; i < 5; i++) {
        arp(w, "10.0.0.254", 9, 1000 + i * 1000);
        arp(w, "10.0.0.254", 1, 1500 + i * 1000);
    }
    CHECK(attack_watch_count(w) == 1);
    const Alert *a = attack_watch_alert(w, 0);
    CHECK(a->kind == ALERT_ROUTER && a->count == 5);
    alert_detail(a, text, sizeof text);
    CHECK(strstr(text, "10.0.0.254 belonged to 02:00:00:00:00:01, but 02:00:00:00:00:09"));

    /* On another network the same address can be another router. */
    attack_watch_set_router(w, "10.0.0.254", NULL);
    arp(w, "10.0.0.254", 7, 90000);
    arp(w, "10.0.0.254", 7, 90001);
    CHECK(attack_watch_count(w) == 1);
    arp(w, "10.0.0.254", 9, 90002);
    CHECK(attack_watch_count(w) == 2);
    attack_watch_set_router(w, NULL, NULL);
    arp(w, "10.0.0.254", 8, 90003);
    CHECK(attack_watch_count(w) == 2);
    attack_watch_free(w);
}

/* The clock is corrected in the middle of a scan and a flood: by an hour back,
 * then an hour forward. Neither may split an alert or lose count for long. */
static void test_clock_changes(void)
{
    AttackWatch *w = attack_watch_new();
    for (int i = 0; i < 3000; i++) {
        long ms = 7200000 + i - (i >= 1000 && i < 2000 ? 3600000 : 0);
        tcp(w, them, i, me, 80, TCP_SYN, ms);
        tcp(w, them, i, me, 1000 + i, TCP_SYN, ms);
    }
    /* Going forward looks like an hour of silence, so that starts new alerts. */
    CHECK(attack_watch_count(w) == 4);
    unsigned long flood = 0, scan = 0;
    for (size_t i = 0; i < attack_watch_count(w); i++) {
        const Alert *a = attack_watch_alert(w, i);
        *(a->kind == ALERT_FLOOD ? &flood : &scan) += a->count;
    }
    CHECK(flood == 3000);
    CHECK(scan == 3002); /* port 80 is in both alerts */

    /* A correction of a few seconds, the usual kind, changes nothing at all. */
    attack_watch_free(w);
    w = attack_watch_new();
    for (int i = 0; i < 3000; i++)
        tcp(w, them, i, me, 80, TCP_SYN, 100000 + i + (i / 300 % 2 ? 2000 : 0));
    CHECK(attack_watch_count(w) == 1 && attack_watch_alert(w, 0)->count == 3000);
    attack_watch_free(w);
}

static void test_limits(void)
{
    AttackWatch *w = attack_watch_new();
    char address[ADDR_LEN];

    for (int i = 0; i < ALERT_MAX + 50; i++) {
        snprintf(address, sizeof address, "10.1.%d.%d", i / 250, i % 250);
        for (int port = 1; port <= SCAN_PORTS; port++)
            tcp(w, address, 1, me, port, TCP_SYN, i);
    }
    CHECK(attack_watch_count(w) == ALERT_MAX);
    CHECK(attack_watch_alert(w, 0)->id == 51);
    CHECK(attack_watch_alert(w, ALERT_MAX - 1)->id == ALERT_MAX + 50);

    attack_watch_clear(w);
    CHECK(attack_watch_count(w) == 0);
    for (int port = 1; port <= SCAN_PORTS; port++)
        tcp(w, them, 1, me, port, TCP_SYN, 1400001);
    CHECK(attack_watch_count(w) == 1 && attack_watch_alert(w, 0)->id == ALERT_MAX + 51);
    attack_watch_free(w);
    attack_watch_free(NULL);
}

int main(void)
{
    test_scan(TCP_SYN, them, me);
    test_scan(0, them, me);
    test_scan(TCP_FIN, them, me);
    test_scan(TCP_FIN | TCP_PSH | TCP_URG, "fe80::66", "fe80::1");
    test_normal_traffic();
    test_flood();
    test_router();
    test_clock_changes();
    test_limits();
    if (!failures)
        puts("attack_watch: all tests passed");
    return failures != 0;
}
