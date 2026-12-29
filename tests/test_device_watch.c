/* Tests of the list of devices that were heard. Packets go through the real decoder,
 * in buffers of their exact size, so AddressSanitizer reports any read past the end. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/device_watch.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

#define NET 0xC0A80100u /* 192.168.1.0 */
static const AddressRange range = { NET + 1, NET + 254 };
static const uint8_t phone[6] = { 0x9A, 1, 2, 3, 4, 5 }, tv[6] = { 0x54, 0x60, 9, 1, 1, 1 },
                     router[6] = { 0x50, 0xC7, 0xBF, 1, 1, 1 };

typedef struct {
    uint8_t data[1500];
    size_t length;
} Bytes;

static void put(Bytes *b, const void *data, size_t n)
{
    memcpy(b->data + b->length, data, n);
    b->length += n;
}
static void put8(Bytes *b, unsigned v) { b->data[b->length++] = (uint8_t)v; }
static void put16(Bytes *b, unsigned v) { put8(b, v >> 8); put8(b, v & 0xFF); }
static void put32(Bytes *b, uint32_t v) { put16(b, v >> 16); put16(b, v & 0xFFFF); }
#define PUT(b, text) put(b, text, sizeof(text) - 1)

static void hear(DeviceWatch *w, const Bytes *b, long time)
{
    PacketInfo info;
    uint8_t *exact = malloc(b->length ? b->length : 1);
    memcpy(exact, b->data, b->length);
    decode_packet(LINK_ETHERNET, exact, b->length, &info);
    device_watch_packet(w, &info, exact, (struct timeval){ time, 0 });
    free(exact);
}

static Bytes ethernet(const uint8_t from[6], unsigned type)
{
    Bytes b = { .length = 0 };
    PUT(&b, "\xFF\xFF\xFF\xFF\xFF\xFF");
    put(&b, from, 6);
    put16(&b, type);
    return b;
}

static Bytes arp(unsigned what, const uint8_t mac[6], uint32_t address, uint32_t about)
{
    Bytes b = ethernet(mac, 0x0806);
    PUT(&b, "\0\1\x08\0\6\4");
    put16(&b, what);
    put(&b, mac, 6);
    put32(&b, address);
    PUT(&b, "\0\0\0\0\0\0");
    put32(&b, about);
    return b;
}

static Bytes udp(const uint8_t mac[6], uint32_t from, unsigned from_port, unsigned to_port,
                 const Bytes *payload)
{
    Bytes b = ethernet(mac, 0x0800);
    PUT(&b, "\x45\0");
    put16(&b, (unsigned)(28 + payload->length));
    PUT(&b, "\0\0\0\0\xFF\x11\0\0");
    put32(&b, from);
    put32(&b, 0xE00000FB);
    put16(&b, from_port);
    put16(&b, to_port);
    put16(&b, (unsigned)(8 + payload->length));
    put16(&b, 0);
    put(&b, payload->data, payload->length);
    return b;
}

/* A device says that a name, in DNS form without the final 0, has an address. */
static Bytes named(const char *name, size_t n, uint32_t address, unsigned seconds)
{
    Bytes b = { .length = 0 };
    PUT(&b, "\0\0\x84\0\0\0\0\2\0\0\0\0");
    PUT(&b, "\4_ipp\4_tcp\5local\0\0\x0C\0\1\0\0\0\x78\0\2\xC0\x0C"); /* something it offers */
    put(&b, name, n);
    put8(&b, 0);
    put16(&b, 1);
    put16(&b, 0x8001);
    put32(&b, seconds);
    put16(&b, 4);
    put32(&b, address);
    return b;
}
#define NAMED(name, address, seconds) named(name, sizeof(name) - 1, address, seconds)

static Bytes dhcp(unsigned op, unsigned type, const uint8_t mac[6], uint32_t has, uint32_t gets,
                  const char *name)
{
    Bytes b = { .length = 0 };
    put8(&b, op);
    PUT(&b, "\1\6\0\0\0\0\7\0\0\0\0");
    put32(&b, has);
    put32(&b, gets);
    put32(&b, 0);
    put32(&b, 0);
    put(&b, mac, 6);
    b.length = 236; /* the rest is empty */
    memset(b.data + 34, 0, 236 - 34);
    PUT(&b, "\x63\x82\x53\x63\0\x35\1");
    put8(&b, type);
    if (name) {
        put8(&b, 12);
        put8(&b, (unsigned)strlen(name));
        put(&b, name, strlen(name));
    }
    put8(&b, 255);
    return b;
}

static void hear_udp(DeviceWatch *w, const uint8_t mac[6], uint32_t from, unsigned from_port,
                     unsigned to_port, Bytes payload, long time)
{
    Bytes b = udp(mac, from, from_port, to_port, &payload);
    hear(w, &b, time);
}

static void hear_arp(DeviceWatch *w, unsigned what, const uint8_t mac[6], uint32_t address,
                     uint32_t about, long time)
{
    Bytes b = arp(what, mac, address, about);
    hear(w, &b, time);
}

static void test_arp(void)
{
    DeviceWatch *w = device_watch_new(&range);
    hear_arp(w, 1, phone, 0, NET + 52, 1);           /* is this address free? */
    hear_arp(w, 1, phone, 0x0A000001, NET + 1, 1);   /* from another network */
    hear_arp(w, 1, (const uint8_t[6]){ 1, 2 }, NET + 9, NET + 1, 1); /* not one device */
    CHECK(device_watch_count(w) == 0);

    hear_arp(w, 1, phone, NET + 52, NET + 1, 100);
    CHECK(device_watch_count(w) == 1);
    const HeardDevice *d = device_watch_device(w, 0);
    CHECK(d->address == NET + 52 && d->has_mac && !memcmp(d->mac, phone, 6));
    CHECK(d->heard == HEARD_ARP && d->last.tv_sec == 100 && !d->name[0]);
    unsigned change = d->change, turn = d->turn;
    hear_arp(w, 1, phone, NET + 52, NET + 1, 200);
    CHECK(d->change == change && d->turn > turn && d->last.tv_sec == 200);

    uint8_t mac[6];
    CHECK(device_watch_needs_maker(w, mac) && !memcmp(mac, phone, 6));
    device_watch_set_maker(w, mac, "Maker");
    CHECK(!device_watch_needs_maker(w, mac) && !strcmp(d->maker, "Maker") && d->change != change);
    hear_arp(w, 2, tv, NET + 52, NET + 52, 300); /* the address went to another device */
    CHECK(!memcmp(d->mac, tv, 6) && !d->maker[0] && device_watch_needs_maker(w, mac));
    device_watch_free(w);
}

/* One device that answers for every address must not fill the list. */
static void test_answers_for_everyone(void)
{
    DeviceWatch *w = device_watch_new(&range);
    for (uint32_t i = 1; i <= 200; i++)
        hear_arp(w, 2, router, NET + i, NET + 250, i);
    CHECK(device_watch_count(w) == 3);
    hear_arp(w, 2, tv, NET + 60, NET + 250, 300);
    CHECK(device_watch_count(w) == 4);
    device_watch_free(w);
}

static void test_mdns(void)
{
    DeviceWatch *w = device_watch_new(&range);
    hear_udp(w, tv, NET + 40, 5353, 5353, NAMED("\2TV\5local", NET + 41, 120), 1);
    CHECK(device_watch_count(w) == 1);
    const HeardDevice *d = device_watch_device(w, 0);
    CHECK(d->address == NET + 40 && d->heard == HEARD_MDNS && !memcmp(d->mac, tv, 6));
    CHECK(!d->name[0]); /* that name was for another address */
    hear_udp(w, tv, NET + 40, 5353, 5353, NAMED("\2TV\5local", NET + 40, 0), 2);
    CHECK(!d->name[0]); /* the name is being given up */
    hear_udp(w, tv, NET + 40, 5353, 5353, NAMED("\2TV\3com", NET + 40, 120), 2);
    CHECK(!d->name[0]);
    hear_udp(w, tv, NET + 40, 5353, 5353,
             NAMED("\x24" "0f8fad5b-d9cb-469f-a165-70867728950e\5local", NET + 40, 120), 2);
    CHECK(!d->name[0]); /* made up by a browser */
    hear_udp(w, tv, NET + 40, 5353, 5353, NAMED("\6My <TV\5local", NET + 40, 120), 3);
    CHECK(!strcmp(d->name, "My ?TV"));

    /* An extender sent the frame, and then the device says who it is. */
    hear_udp(w, router, NET + 41, 5353, 5353, NAMED("\1x\5local", NET + 41, 120), 4);
    d = device_watch_device(w, 1);
    CHECK(d->mac_is_guess && !memcmp(d->mac, router, 6));
    hear_arp(w, 1, phone, NET + 41, NET + 1, 5);
    CHECK(!d->mac_is_guess && !memcmp(d->mac, phone, 6) && !strcmp(d->name, "x"));
    device_watch_free(w);
}

static void test_dhcp(void)
{
    enum { REQUEST = 3, ACK = 5, NAK = 6 };
    DeviceWatch *w = device_watch_new(&range);
    hear_udp(w, phone, 0, 68, 67, dhcp(1, REQUEST, phone, 0, 0, "Pixel-8"), 1);
    hear_udp(w, router, NET + 1, 67, 68, dhcp(2, NAK, phone, 0, NET + 52, NULL), 1);
    CHECK(device_watch_count(w) == 0); /* it only asked */
    hear_arp(w, 1, phone, NET + 52, NET + 52, 2);
    CHECK(device_watch_count(w) == 1);
    const HeardDevice *d = device_watch_device(w, 0);
    CHECK(!strcmp(d->name, "Pixel-8") && d->heard == (HEARD_ARP | HEARD_DHCP));
    hear_udp(w, phone, NET + 52, 5353, 5353, NAMED("\5Pixel\5local", NET + 52, 120), 3);
    hear_arp(w, 1, phone, NET + 52, NET + 1, 4);
    CHECK(!strcmp(d->name, "Pixel")); /* what it calls itself counts more */

    hear_udp(w, tv, 0, 68, 67, dhcp(1, REQUEST, tv, 0, 0, "tv.lan"), 5);
    hear_udp(w, router, NET + 1, 67, 68, dhcp(2, ACK, tv, 0, NET + 40, NULL), 5);
    CHECK(device_watch_count(w) == 2 && device_watch_device(w, 1)->address == NET + 40);
    CHECK(!strcmp(device_watch_device(w, 1)->name, "tv"));
    hear_udp(w, router, NET + 77, 68, 67, dhcp(1, REQUEST, router, NET + 77, 0, NULL), 6);
    CHECK(device_watch_count(w) == 3); /* it already uses the address */
    device_watch_free(w);
}

static void test_known(void)
{
    DeviceWatch *w = device_watch_new(&range);
    device_watch_add(w, NET + 10, tv, "my-laptop");
    device_watch_add(w, 0x0A000001, tv, NULL);
    CHECK(device_watch_count(w) == 1);
    const HeardDevice *d = device_watch_device(w, 0);
    CHECK(!d->heard && d->turn && !strcmp(d->name, "my-laptop"));
    hear_udp(w, tv, NET + 10, 5353, 5353, NAMED("\5other\5local", NET + 10, 120), 1);
    CHECK(d->heard == HEARD_MDNS && !strcmp(d->name, "my-laptop"));
    device_watch_free(w);
}

static void test_limits(void)
{
    const AddressRange large = { 0x0A000001, 0x0A0003FE };
    DeviceWatch *w = device_watch_new(&large);
    for (uint32_t i = 0; i < 1000; i++) {
        const uint8_t mac[6] = { 2, 0, 0, 0, (uint8_t)(i >> 8), (uint8_t)i };
        hear_arp(w, 1, mac, large.first + i, large.first, i);
    }
    CHECK(device_watch_count(w) == DEVICE_WATCH_MAX);
    device_watch_free(w);
}

/* Random damage: must never crash, overread or let odd characters through. */
static void test_damage(void)
{
    DeviceWatch *w = device_watch_new(&range);
    Bytes name = NAMED("\2TV\5local", NET + 40, 120);
    Bytes join = dhcp(1, 3, phone, NET + 52, 0, "Pixel-8"), ok = dhcp(2, 5, tv, 0, NET + 40, NULL);
    const Bytes good[] = { arp(1, phone, NET + 52, NET + 1), udp(tv, NET + 40, 5353, 5353, &name),
                           udp(phone, 0, 68, 67, &join), udp(router, NET + 1, 67, 68, &ok) };
    srand(1);
    for (size_t kind = 0; kind < 4; kind++) {
        for (size_t cut = 0; cut <= good[kind].length; cut++) {
            Bytes b = good[kind];
            b.length = cut;
            hear(w, &b, 1);
        }
        for (int i = 0; i < 50000; i++) {
            Bytes b = good[kind];
            for (int k = rand() % 6; k >= 0; k--) /* mostly what follows the headers */
                b.data[(rand() % 4 ? 42 : 0) + (size_t)rand() % (b.length - 42 + 1)] =
                    (uint8_t)rand();
            hear(w, &b, i);
        }
    }
    for (size_t i = 0; i < device_watch_count(w); i++) {
        const HeardDevice *d = device_watch_device(w, i);
        CHECK(d->address >= range.first && d->address <= range.last);
        for (const char *c = d->name; *c; c++)
            CHECK(strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_. ?", *c));
    }
    device_watch_free(w);
}

int main(void)
{
    test_arp();
    test_answers_for_everyone();
    test_mdns();
    test_dhcp();
    test_known();
    test_limits();
    test_damage();
    if (!failures)
        puts("device_watch: all tests passed");
    return failures != 0;
}
