/* Reading addresses, and the packets in which devices tell their names. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/lan.h"
#include "../src/names.h"

static void test_ranges(void)
{
    AddressRange range;
    assert(!lan_parse_range("192.168.1.77/24", &range));
    assert(range.first == 0xC0A80101 && range.last == 0xC0A801FE);
    assert(!lan_parse_range("10.1.2.3", &range) && range.first == 0x0A010203 &&
           range.last == range.first);
    assert(!lan_parse_range("10.0.0.4/31", &range) && range.last - range.first == 1);
    assert(!lan_parse_range("172.16.0.0/22", &range) &&
           range.last - range.first + 1 <= LAN_MAX_ADDRESSES);
    assert(!lan_parse_range("255.255.255.255/32", &range) && range.first == UINT32_MAX);
    static const char *const wrong[] = { "", "/", "/24", "10.0.0.0/", "10.0.0.0/8", "10.0.0.0/33",
                                         "10.0.0.0/-1", "10.0.0.0/ 24", "10.0.0.0/24x",
                                         "10.0.0", "300.1.1.1", "example.org", "::1",
                                         "10.0.0.0/99999999999999999999" };
    for (size_t i = 0; i < sizeof wrong / sizeof *wrong; i++)
        assert(lan_parse_range(wrong[i], &range));

    char text[LAN_ADDRESS_LEN];
    lan_address_text(0xC0A80101, text);
    assert(strcmp(text, "192.168.1.1") == 0);
    assert(lan_mac_is_random((const uint8_t[6]){ 0x9A }) &&
           !lan_mac_is_random((const uint8_t[6]){ 0x3C }));
}

static size_t reverse_answer(uint8_t *out, const char *labels, size_t labels_len)
{
    size_t n = names_ask_reverse(out, 7, 0xC0A80117);
    static const uint8_t record[] = { 0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0 };
    out[2] = 0x84;
    out[7] = 1;
    memcpy(out + n, record, sizeof record);
    out[n + 11] = (uint8_t)labels_len;
    memcpy(out + n + 12, labels, labels_len);
    return n + 12 + labels_len;
}

static size_t netbios_answer(uint8_t *out)
{
    size_t n = names_ask_netbios(out, 7) - 4;
    static const uint8_t record[] = { 0, 0x21, 0, 1, 0, 0, 0, 0, 0, 37, 2 };
    out[2] = 0x84;
    out[5] = 0;
    out[7] = 1;
    memcpy(out + n, record, sizeof record);
    memcpy(out + n + 11, "WORKGROUP      \0\x84\0OFFICE-PC      \0\4\0", 36);
    return n + 47;
}

static void test_answers(void)
{
    uint8_t packet[400] = { 0 };
    char name[64];
    uint32_t address = 0;

    size_t len = reverse_answer(packet, "\7printer\5local", 15);
    assert(names_read_reverse(packet, len, &address, name, sizeof name));
    assert(address == 0xC0A80117 && strcmp(name, "printer") == 0);
    packet[3] = 3; /* no such name */
    assert(!names_read_reverse(packet, len, &address, name, sizeof name));

    len = reverse_answer(packet, "\5<b>\n!", 7); /* not to be trusted */
    assert(names_read_reverse(packet, len, &address, name, sizeof name));
    assert(strcmp(name, "?b???") == 0);
    len = reverse_answer(packet, "\xC0\x36", 2); /* may point at itself */
    names_read_reverse(packet, len, &address, name, sizeof name);
    len = names_ask_reverse(packet, 7, 1); /* a question is no answer */
    assert(!names_read_reverse(packet, len, &address, name, sizeof name));

    len = netbios_answer(packet);
    assert(names_read_netbios(packet, len, name, sizeof name));
    assert(strcmp(name, "OFFICE-PC") == 0);
}

/* Exact-size copies, so that the sanitizer sees any read past the end. */
static void feed(const uint8_t *packet, size_t len)
{
    char name[64];
    uint32_t address;
    uint8_t *copy = malloc(len ? len : 1);
    memcpy(copy, packet, len);
    if (names_read_reverse(copy, len, &address, name, sizeof name))
        assert(strlen(name) < sizeof name && name[0]);
    if (names_read_netbios(copy, len, name, sizeof name))
        assert(strlen(name) < sizeof name && name[0]);
    free(copy);
}

static void test_damage(void)
{
    srand(1);
    for (int kind = 0; kind < 2; kind++) {
        uint8_t good[400] = { 0 };
        size_t len = kind ? netbios_answer(good) : reverse_answer(good, "\7printer\5local", 15);
        for (size_t cut = 0; cut <= len; cut++)
            feed(good, cut);
        for (int i = 0; i < 100000; i++) {
            uint8_t bad[400];
            memcpy(bad, good, len);
            for (int n = rand() % 6; n >= 0; n--)
                bad[(size_t)rand() % len] = (uint8_t)rand();
            feed(bad, len);
        }
    }
}

int main(void)
{
    test_ranges();
    test_answers();
    test_damage();
    puts("names: all tests passed");
    return 0;
}
