#include "names.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#define HEADER 12
#define TYPE_A 1
#define TYPE_PTR 12
#define TYPE_NBSTAT 0x21
#define CLASS_IN 1

static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

static size_t put16(uint8_t *packet, size_t at, uint16_t value)
{
    packet[at] = (uint8_t)(value >> 8);
    packet[at + 1] = (uint8_t)value;
    return at + 2;
}

/* A header that asks one question. flags is 0x0100 to ask a DNS server to look
 * further than its own records. */
static size_t put_header(uint8_t *packet, uint16_t id, uint16_t flags)
{
    memset(packet, 0, HEADER);
    put16(packet, 0, id);
    put16(packet, 2, flags);
    put16(packet, 4, 1);
    return HEADER;
}

size_t names_ask_reverse(uint8_t packet[NAMES_PACKET], uint16_t id, uint32_t address)
{
    size_t at = put_header(packet, id, 0x0100);
    for (int i = 0; i < 4; i++) { /* the last number comes first */
        int n = snprintf((char *)packet + at + 1, 4, "%u", address >> (8 * i) & 0xFF);
        packet[at] = (uint8_t)n;
        at += 1 + (size_t)n;
    }
    static const char zone[] = "\7in-addr\4arpa"; /* and the final 0 */
    memcpy(packet + at, zone, sizeof zone);
    at = put16(packet, at + sizeof zone, TYPE_PTR);
    return put16(packet, at, CLASS_IN);
}

size_t names_ask_netbios(uint8_t packet[NAMES_PACKET], uint16_t id)
{
    size_t at = put_header(packet, id, 0);
    /* The name "*", padded with zeros, each half byte written as a letter. */
    packet[at++] = 32;
    memset(packet + at, 'A', 32);
    packet[at] = 'C';
    packet[at + 1] = 'K';
    at += 32;
    packet[at++] = 0;
    at = put16(packet, at, TYPE_NBSTAT);
    return put16(packet, at, CLASS_IN);
}

/* Reads a name, following compression pointers, and returns where the record
 * goes on, or 0 if it is damaged. Text that does not fit is cut off. */
static size_t read_name(const uint8_t *data, size_t len, size_t at, char *text, size_t size)
{
    size_t next = 0, used = 0;
    int jumps = 0;

    text[0] = '\0';
    while (at < len) {
        unsigned n = data[at];
        if (n == 0)
            return next ? next : at + 1;
        if ((n & 0xC0) == 0xC0) {
            if (at + 1 >= len || ++jumps > 16) /* a loop */
                return 0;
            if (!next)
                next = at + 2;
            at = (n & 0x3F) << 8 | data[at + 1];
            continue;
        }
        if (n > 63 || at + 1 + n > len)
            return 0;
        for (unsigned i = 0; i <= n && used + 1 < size; i++) {
            if (i == n)
                text[used++] = '.';
            else
                text[used++] = (char)data[at + 1 + i];
        }
        text[used] = '\0';
        at += 1 + n;
    }
    return 0;
}

/* Keeps only characters that belong in a device name. */
bool names_clean(char *name)
{
    static const char *const endings[] = { ".local", ".lan", ".home", ".home.arpa", ".localdomain",
                                           ".internal", ".mshome.net" };
    size_t len = strlen(name);
    while (len > 0 && (name[len - 1] == '.' || name[len - 1] == ' '))
        name[--len] = '\0';
    for (size_t i = 0; i < len; i++)
        if (!isalnum((unsigned char)name[i]) && !strchr("-_. ", name[i]))
            name[i] = '?';
    for (size_t i = 0; i < sizeof endings / sizeof *endings; i++) {
        size_t n = strlen(endings[i]);
        if (len > n && strcasecmp(name + len - n, endings[i]) == 0) {
            name[len - n] = '\0';
            break;
        }
    }
    return name[0] != '\0';
}

static bool read_reverse_address(const char *name, uint32_t *address)
{
    unsigned d, c, b, a;
    int end = 0;
    if (sscanf(name, "%3u.%3u.%3u.%3u.%n", &d, &c, &b, &a, &end) != 4 || end == 0 ||
        strcasecmp(name + end, "in-addr.arpa.") != 0 || a > 255 || b > 255 || c > 255 || d > 255)
        return false;
    *address = a << 24 | b << 16 | c << 8 | d;
    return true;
}

bool names_read_reverse(const uint8_t *data, size_t len, uint32_t *address, char *name, size_t size)
{
    char text[256];

    if (len < HEADER || !(data[2] & 0x80) || (data[3] & 0x0F) != 0)
        return false; /* a question, or an error such as "no such name" */
    size_t at = HEADER;
    for (unsigned n = get16(data + 4); n > 0; n--) {
        at = read_name(data, len, at, text, sizeof text);
        if (!at || at + 4 > len)
            return false;
        at += 4;
    }
    for (unsigned n = get16(data + 6); n > 0; n--) {
        at = read_name(data, len, at, text, sizeof text);
        if (!at || at + 10 > len)
            return false;
        unsigned type = get16(data + at), length = get16(data + at + 8);
        at += 10;
        if (at + length > len)
            return false;
        if (type == TYPE_PTR && read_reverse_address(text, address) &&
            read_name(data, len, at, name, size) && names_clean(name))
            return true;
        at += length;
    }
    return false;
}

/* Browsers announce made-up names, such as 5d2f...-....local, to hide the address. */
static bool is_made_up(const char *name)
{
    return strlen(name) == 36 && strspn(name, "0123456789abcdefABCDEF-") == 36 &&
           name[8] == '-' && name[13] == '-' && name[18] == '-' && name[23] == '-';
}

bool names_read_mdns(const uint8_t *data, size_t len, uint32_t sender, char *name, size_t size)
{
    static const char ending[] = ".local.";
    char text[256];

    if (len < HEADER || !(data[2] & 0x80))
        return false; /* a question, perhaps whether a name is still free */
    size_t at = HEADER;
    for (unsigned n = get16(data + 4); n > 0; n--) {
        at = read_name(data, len, at, text, sizeof text);
        if (!at || at + 4 > len)
            return false;
        at += 4;
    }
    unsigned records = (unsigned)get16(data + 6) + get16(data + 8) + get16(data + 10);
    for (; records > 0; records--) {
        at = read_name(data, len, at, text, sizeof text);
        if (!at || at + 10 > len)
            return false;
        const uint8_t *r = data + at;
        size_t length = get16(r + 8), n = strlen(text);
        at += 10;
        if (at + length > len)
            return false;
        bool leaving = get16(r + 4) == 0 && get16(r + 6) == 0; /* valid for 0 seconds */
        /* The highest bit of the class has a meaning of its own in mDNS. */
        if (get16(r) == TYPE_A && (get16(r + 2) & 0x7FFF) == CLASS_IN && length == 4 && !leaving &&
            ((uint32_t)get16(data + at) << 16 | get16(data + at + 2)) == sender &&
            n >= sizeof ending && strcasecmp(text + n - (sizeof ending - 1), ending) == 0) {
            text[n - (sizeof ending - 1)] = '\0';
            if (!is_made_up(text) && names_clean(text)) {
                snprintf(name, size, "%s", text);
                return true;
            }
        }
        at += length;
    }
    return false;
}

bool names_read_netbios(const uint8_t *data, size_t len, char *name, size_t size)
{
    char text[256];

    if (len < HEADER || !(data[2] & 0x80) || (data[3] & 0x0F) != 0 || get16(data + 6) == 0)
        return false;
    size_t at = read_name(data, len, HEADER, text, sizeof text);
    if (!at || at + 11 > len || get16(data + at) != TYPE_NBSTAT)
        return false;
    at += 10;
    /* Rows of 18 bytes: a padded name, what kind of name it is, and flags. */
    unsigned rows = data[at++];
    for (; rows > 0 && at + 18 <= len; rows--, at += 18) {
        bool is_group = data[at + 16] & 0x80;
        if (data[at + 15] != 0 || is_group)
            continue; /* a service or a workgroup, not the computer */
        snprintf(name, size, "%.15s", (const char *)data + at);
        return names_clean(name);
    }
    return false;
}
