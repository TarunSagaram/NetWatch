/* Tests of the website list. Packets go through the real decoder, in buffers of their
 * exact size, so AddressSanitizer reports any read past the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/site_watch.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

typedef struct {
    uint8_t data[4096];
    size_t length;
} Bytes;

static void put(Bytes *b, const void *data, size_t n)
{
    memcpy(b->data + b->length, data, n);
    b->length += n;
}
static void put8(Bytes *b, unsigned v)
{
    b->data[b->length++] = (uint8_t)v;
}
static void put16(Bytes *b, unsigned v)
{
    put8(b, v >> 8);
    put8(b, v & 0xFF);
}
#define PUT(b, text) put(b, text, sizeof(text) - 1)

/* Sends one IPv4 packet from 10.0.0.1 to 10.0.0.2, or back. */
static void send_packet(SiteWatch *w, bool tcp, bool back, uint16_t from, uint16_t to,
                        uint32_t seq, const uint8_t *payload, size_t n, long time)
{
    size_t header = tcp ? 20 : 8, total = 20 + header + n;
    uint8_t *p = calloc(1, total);
    PacketInfo info;

    p[0] = 0x45;
    p[2] = (uint8_t)(total >> 8);
    p[3] = (uint8_t)total;
    p[9] = tcp ? 6 : 17;
    memcpy(p + 12, back ? "\x0A\0\0\2\x0A\0\0\1" : "\x0A\0\0\1\x0A\0\0\2", 8);
    p[20] = (uint8_t)(from >> 8);
    p[21] = (uint8_t)from;
    p[22] = (uint8_t)(to >> 8);
    p[23] = (uint8_t)to;
    if (tcp) {
        for (int i = 0; i < 4; i++)
            p[24 + i] = (uint8_t)(seq >> (24 - 8 * i));
        p[32] = 0x50;
    }
    if (n)
        memcpy(p + 20 + header, payload, n);
    decode_packet(LINK_RAW, p, total, &info);
    site_watch_packet(w, &info, p, (struct timeval){time, 0});
    free(p);
}

/* ---- DNS ---- */

static Bytes dns(const char *encoded_name, size_t n, unsigned type, unsigned flags,
                 unsigned answers)
{
    Bytes b = {.length = 0};
    put16(&b, 0x1234);
    put16(&b, flags);
    put16(&b, 1);
    put16(&b, answers);
    put16(&b, 0);
    put16(&b, 0);
    put(&b, encoded_name, n);
    put8(&b, 0);
    put16(&b, type);
    put16(&b, 1);
    return b;
}
#define DNS(name, type, flags, answers) dns(name, sizeof(name) - 1, type, flags, answers)
#define EXAMPLE "\3WwW\7example\3com"

static void ask(SiteWatch *w, Bytes b, long time)
{
    send_packet(w, false, false, 50000, 53, 0, b.data, b.length, time);
}
static void answer(SiteWatch *w, Bytes b, long time)
{
    send_packet(w, false, true, 53, 50000, 0, b.data, b.length, time);
}

static void test_dns(void)
{
    SiteWatch *w = site_watch_new();
    ask(w, DNS(EXAMPLE, 1, 0x0100, 0), 100);
    ask(w, DNS(EXAMPLE, 28, 0x0100, 0), 100); /* the same visit */
    CHECK(site_watch_count(w) == 1);
    const Site *s = site_watch_site(w, 0);
    CHECK(!strcmp(s->name, "www.example.com") && s->lookups == 1 && !s->address[0]);
    unsigned change = site_watch_change(w);

    Bytes reply = DNS(EXAMPLE, 1, 0x8180, 2);
    PUT(&reply, "\xC0\x0C\0\5\0\1\0\0\0\1\0\4\1x\xC0\x10"); /* an alias first */
    PUT(&reply, "\xC0\x2D\0\1\0\1\0\0\0\1\0\4\xC0\0\2\7");
    answer(w, reply, 101);
    CHECK(!strcmp(s->address, "192.0.2.7") && !s->missing && s->lookups == 1);
    CHECK(site_watch_change(w) != change);

    ask(w, DNS(EXAMPLE, 1, 0x0100, 0), 110);
    CHECK(s->lookups == 2 && s->last.tv_sec == 110);

    ask(w, DNS("\4nope\7invalid", 1, 0x0100, 0), 111);
    answer(w, DNS("\4nope\7invalid", 1, 0x8183, 0), 111);
    CHECK(site_watch_count(w) == 2 && site_watch_site(w, 1)->missing);

    /* Not sites: looking up an address's name, other types, strange names, no name */
    ask(w, DNS("\1" "1\7in-addr\4arpa", 12, 0x0100, 0), 112);
    ask(w, DNS("\1" "1\7in-addr\4arpa", 1, 0x0100, 0), 112);
    ask(w, DNS(EXAMPLE "x", 16, 0x0100, 0), 112);
    ask(w, DNS("\5<b>hi\3com", 1, 0x0100, 0), 112);
    ask(w, DNS("\3a.b\3com", 1, 0x0100, 0), 112);
    ask(w, DNS("", 1, 0x0100, 0), 112);
    answer(w, DNS("\5never\5asked", 1, 0x8180, 0), 112);
    CHECK(site_watch_count(w) == 2);

    site_watch_clear(w);
    CHECK(site_watch_count(w) == 0);
    site_watch_free(w);

    DnsMessage m;
    for (size_t cut = 0; cut < reply.length; cut++) {
        uint8_t *exact = malloc(cut + 1);
        memcpy(exact + 1, reply.data, cut);
        dns_read(exact + 1, cut, &m);
        CHECK(!m.address[0]);
        free(exact);
    }
}

/* ---- HTTPS ---- */

/* A ClientHello with filler before the name, as browsers send in any order. */
static Bytes hello(const char *name, size_t filler)
{
    Bytes b = {.length = 0};
    size_t n = name ? strlen(name) : 0;
    size_t extensions = 4 + filler + (name ? 9 + n : 0);
    size_t body = 2 + 32 + 1 + 4 + 2 + 2 + extensions;

    PUT(&b, "\x16\3\1");
    put16(&b, (unsigned)body + 4);
    put16(&b, 0x0100);
    put16(&b, (unsigned)body);
    put16(&b, 0x0303);
    b.length += 32;
    put8(&b, 0);
    PUT(&b, "\0\2\x13\1\1\0");
    put16(&b, (unsigned)extensions);
    put16(&b, 21);
    put16(&b, (unsigned)filler);
    b.length += filler;
    if (name) {
        put16(&b, 0);
        put16(&b, (unsigned)n + 5);
        put16(&b, (unsigned)n + 3);
        put8(&b, 0);
        put16(&b, (unsigned)n);
        put(&b, name, n);
    }
    return b;
}

static void send_part(SiteWatch *w, uint16_t port, uint32_t start, const Bytes *b, size_t from,
                      size_t to, long time)
{
    send_packet(w, true, false, port, 443, start + (uint32_t)from, b->data + from, to - from, time);
}

static const Site *only_site(const SiteWatch *w)
{
    static const Site none;
    CHECK(site_watch_count(w) == 1);
    return site_watch_count(w) == 1 ? site_watch_site(w, 0) : &none;
}

static void test_https(void)
{
    SiteWatch *w = site_watch_new();
    Bytes small = hello("Shop.Example", 10);
    send_part(w, 1000, 5, &small, 0, small.length, 1);
    CHECK(!strcmp(only_site(w)->name, "shop.example"));
    CHECK(!strcmp(only_site(w)->address, "10.0.0.2") && only_site(w)->connections == 1);
    send_part(w, 1000, 5, &small, 0, small.length, 1); /* sent again, or seen twice */
    CHECK(only_site(w)->connections == 1);
    send_part(w, 1000, 900000, &small, 0, small.length, 9); /* the port was used again */
    send_part(w, 1001, 5, &small, 0, small.length, 9);
    CHECK(only_site(w)->connections == 3 && only_site(w)->lookups == 0);
    site_watch_clear(w);

    /* In three packets, with repeats and overlaps. The numbers wrap around. */
    Bytes large = hello("big.example", 1800);
    uint32_t start = UINT32_MAX - 700;
    send_part(w, 2000, start, &large, 0, 600, 2);
    send_part(w, 2000, start, &large, 0, 600, 2);
    send_part(w, 2000, start, &large, 500, 1400, 2);
    send_part(w, 2000, start, &large, 700, 800, 2);
    CHECK(site_watch_count(w) == 0);
    send_part(w, 2000, start, &large, 1400, large.length, 2);
    CHECK(!strcmp(only_site(w)->name, "big.example") && only_site(w)->connections == 1);
    site_watch_clear(w);

    /* Even one byte at a time */
    for (size_t i = 0; i < small.length; i++)
        send_part(w, 2001, 77, &small, i, i + 1, 3);
    CHECK(!strcmp(only_site(w)->name, "shop.example"));
    site_watch_clear(w);

    /* A missing packet must not produce a made-up name. */
    send_part(w, 2002, 0, &large, 0, 600, 4);
    send_part(w, 2002, 0, &large, 1400, large.length, 4);
    /* No name, a bad name, and something that is not TLS */
    Bytes other = hello(NULL, 10);
    send_part(w, 2003, 0, &other, 0, other.length, 4);
    other = hello("bad\nname", 10);
    send_part(w, 2004, 0, &other, 0, other.length, 4);
    send_packet(w, true, false, 2005, 443, 0, (const uint8_t *)"GET / HTTP/1.1", 14, 4);
    CHECK(site_watch_count(w) == 0);

    /* Many unfinished connections push out the oldest, not the program. */
    for (uint16_t port = 3000; port < 4000; port++)
        send_part(w, port, 0, &large, 0, 600, 5);
    send_part(w, 3000, 0, &large, 600, large.length, 5);
    CHECK(site_watch_count(w) == 0);
    send_part(w, 3999, 0, &large, 600, large.length, 5);
    CHECK(site_watch_count(w) == 1);
    site_watch_free(w);
}

static void test_limits(void)
{
    SiteWatch *w = site_watch_new();
    char name[32];
    for (int i = 0; i < SITE_WATCH_MAX + 10; i++) {
        snprintf(name, sizeof name, "s%d.example", i);
        Bytes b = hello(name, 0);
        send_part(w, 1000, (uint32_t)i * 100000, &b, 0, b.length, i == 0 ? 99999 : i);
    }
    /* The first one was seen most recently, so the ones after it had to go. */
    CHECK(site_watch_count(w) == SITE_WATCH_MAX);
    CHECK(!strcmp(site_watch_site(w, 0)->name, "s0.example"));
    CHECK(!strcmp(site_watch_site(w, 1)->name, "s11.example"));
    for (size_t i = 1; i < site_watch_count(w); i++)
        CHECK(site_watch_site(w, i - 1)->id < site_watch_site(w, i)->id);
    site_watch_free(w);
}

/* Random damage: must never crash, overread or let odd characters through. */
static void test_damage(void)
{
    SiteWatch *w = site_watch_new();
    Bytes query = DNS(EXAMPLE, 1, 0x8180, 1), secure = hello("shop.example", 10);
    PUT(&query, "\xC0\x0C\0\1\0\1\0\0\0\1\0\4\xC0\0\2\7");
    srand(1);
    for (int i = 0; i < 100000; i++) {
        Bytes b = i % 2 ? query : secure;
        for (int k = rand() % 6; k >= 0; k--)
            b.data[(size_t)rand() % b.length] = (uint8_t)rand();
        b.length = (size_t)rand() % (b.length + 1);
        if (i % 2) {
            b.data[2] &= (uint8_t)(i % 4 == 1 ? 0x7F : 0xFF);
            send_packet(w, i % 5 == 0, false, 50000, 53, 0, b.data, b.length, i);
        } else {
            send_part(w, (uint16_t)(i % 300), (uint32_t)(i % 3), &b, 0, b.length, i);
        }
    }
    for (size_t i = 0; i < site_watch_count(w); i++) {
        const char *name = site_watch_site(w, i)->name;
        CHECK(name[0] && strspn(name, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == strlen(name));
    }
    site_watch_free(w);
}

int main(void)
{
    test_dns();
    test_https();
    test_limits();
    test_damage();
    if (!failures)
        puts("site_watch: all tests passed");
    return failures != 0;
}
