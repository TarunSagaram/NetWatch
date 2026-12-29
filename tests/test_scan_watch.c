#include <stdio.h>
#include <string.h>

#include "../src/scan_watch.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static uint16_t tcp(ScanWatch *w, const char *src, int sport, const char *dst, int dport,
                    uint8_t flags, long usec)
{
    PacketInfo p = {.protocol = PROTO_TCP, .has_ports = true, .tcp_flags = flags};
    snprintf(p.src, sizeof p.src, "%s", src);
    snprintf(p.dst, sizeof p.dst, "%s", dst);
    p.src_port = (uint16_t)sport;
    p.dst_port = (uint16_t)dport;
    return scan_watch_packet(w, &p, (struct timeval){10, usec});
}

static void check_exchange(const ScanWatch *w, uint16_t port, const char *want)
{
    char text[160];
    const PortStory *s = scan_watch_port(w, port);
    CHECK(s != NULL);
    if (!s)
        return;
    port_story_exchange(s, text, sizeof text);
    CHECK(!strcmp(text, want));
}

int main(void)
{
    const char *me = "10.0.0.1", *it = "10.0.0.2";
    ScanWatch *w = scan_watch_new(it, 1, 65535);

    tcp(w, me, 50000, it, 22, TCP_SYN, 1000);
    CHECK(scan_watch_port(w, 22)->verdict == VERDICT_WAITING);
    tcp(w, it, 22, me, 50000, TCP_SYN | TCP_ACK, 3500);
    tcp(w, me, 50000, it, 22, TCP_ACK, 3600);
    tcp(w, me, 50000, it, 22, TCP_RST | TCP_ACK, 3700); /* our own hang-up */
    CHECK(scan_watch_port(w, 22)->verdict == VERDICT_OPEN);
    CHECK(scan_watch_port(w, 22)->reply_ms > 2.49 && scan_watch_port(w, 22)->reply_ms < 2.51);
    check_exchange(w, 22, "→ SYN  ← SYN-ACK  → ACK  → RST-ACK");

    tcp(w, me, 50001, it, 23, TCP_SYN, 0);
    tcp(w, it, 23, me, 50001, TCP_RST | TCP_ACK, 100);
    CHECK(scan_watch_port(w, 23)->verdict == VERDICT_CLOSED);

    tcp(w, me, 50002, it, 24, TCP_SYN, 0);
    CHECK(tcp(w, me, 50002, it, 24, TCP_SYN, 900000) == 0); /* resent */
    PacketInfo icmp = {.protocol = PROTO_ICMP, .rejected_port = 24, .rejected_src_port = 50002};
    snprintf(icmp.rejected_addr, sizeof icmp.rejected_addr, "%s", it);
    CHECK(scan_watch_packet(w, &icmp, (struct timeval){11, 0}) == 24);
    CHECK(scan_watch_port(w, 24)->verdict == VERDICT_REJECTED);

    tcp(w, me, 50003, it, 25, TCP_SYN, 0);
    CHECK(tcp(w, "10.0.0.9", 25, me, 50003, TCP_SYN | TCP_ACK, 5) == 0); /* another host */
    CHECK(tcp(w, it, 25, me, 1234, TCP_RST, 5) == 0);                    /* another connection */
    scan_watch_finish(w);
    CHECK(scan_watch_port(w, 25)->verdict == VERDICT_SILENT);
    CHECK(scan_watch_port(w, 26) == NULL);

    const unsigned *n = scan_watch_counts(w);
    CHECK(n[VERDICT_OPEN] == 1 && n[VERDICT_CLOSED] == 1 && n[VERDICT_REJECTED] == 1);
    CHECK(n[VERDICT_SILENT] == 1 && n[VERDICT_WAITING] == 0);
    scan_watch_free(w);

    /* Scanning ourselves: our own RST leaves from a port that is also in range. */
    const char *lo = "127.0.0.1";
    w = scan_watch_new(lo, 1, 65535);
    tcp(w, lo, 40000, lo, 80, TCP_SYN, 0);
    tcp(w, lo, 80, lo, 40000, TCP_SYN | TCP_ACK, 10);
    tcp(w, lo, 40000, lo, 80, TCP_RST | TCP_ACK, 20);
    CHECK(scan_watch_port(w, 80)->verdict == VERDICT_OPEN);
    CHECK(scan_watch_port(w, 40000) == NULL);
    /* The probe's own port equals the target port, so it reaches itself. */
    tcp(w, lo, 43556, lo, 43556, TCP_SYN, 0);
    tcp(w, lo, 43556, lo, 43556, TCP_SYN | TCP_ACK, 5);
    CHECK(scan_watch_port(w, 43556)->verdict == VERDICT_CLOSED);
    scan_watch_free(w);

    CHECK(scan_watch_new(it, 0, 10) == NULL);
    CHECK(scan_watch_new(it, 10, 5) == NULL);

    if (!failures)
        puts("scan_watch: all tests passed");
    return failures != 0;
}
