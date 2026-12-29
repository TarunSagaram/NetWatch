#include "site_names.h"

#include <arpa/inet.h>
#include <string.h>

enum { DNS_A = 1, DNS_AAAA = 28, DNS_HTTPS = 65, DNS_INTERNET = 1, DNS_NO_SUCH_NAME = 3 };

static unsigned be16(const uint8_t *p)
{
    return (unsigned)p[0] << 8 | p[1];
}

/* Adds one character of a name. Names come from the network, so anything that
 * does not belong in one is refused instead of shown. */
static bool add_char(char *name, size_t *length, uint8_t c)
{
    if (c >= 'A' && c <= 'Z')
        c += 'a' - 'A';
    bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    if (!ok || *length + 1 >= SITE_NAME_LEN)
        return false;
    name[(*length)++] = (char)c;
    name[*length] = '\0';
    return true;
}

/* ---- DNS ---- */

/* Moves *at past a name without reading it. */
static bool skip_name(const uint8_t *data, size_t length, size_t *at)
{
    while (*at < length) {
        uint8_t size = data[*at];
        if (size >= 0xC0) { /* the rest is written elsewhere in the message */
            *at += 2;
            return *at <= length;
        }
        if (size > 63)
            return false;
        *at += 1 + (size_t)size;
        if (size == 0)
            return true;
    }
    return false;
}

/* The question comes first, so its name is never shortened with a pointer. */
static bool read_question_name(const uint8_t *data, size_t length, size_t *at, char *name)
{
    size_t n = 0;
    name[0] = '\0';
    while (*at < length) {
        uint8_t size = data[(*at)++];
        if (size == 0)
            return n > 0;
        if (size > 63 || length - *at < size || (n > 0 && !add_char(name, &n, '.')))
            return false;
        for (uint8_t i = 0; i < size; i++) {
            uint8_t c = data[*at + i];
            if (c == '.' || !add_char(name, &n, c))
                return false;
        }
        *at += size;
    }
    return false;
}

static void read_first_address(const uint8_t *data, size_t length, size_t at, unsigned answers,
                               char *address)
{
    for (; answers > 0 && skip_name(data, length, &at) && length - at >= 10; answers--) {
        unsigned type = be16(data + at), size = be16(data + at + 8);
        at += 10;
        if (length - at < size)
            return;
        if ((type == DNS_A && size == 4) || (type == DNS_AAAA && size == 16)) {
            inet_ntop(type == DNS_A ? AF_INET : AF_INET6, data + at, address, ADDR_LEN);
            return;
        }
        at += size; /* such as an alias, which comes before the address */
    }
}

bool dns_read(const uint8_t *data, size_t length, DnsMessage *out)
{
    size_t at = 12;

    memset(out, 0, sizeof *out);
    if (length < 12 || (data[2] & 0x78) != 0 || be16(data + 4) != 1)
        return false; /* not an ordinary lookup of one name */
    if (!read_question_name(data, length, &at, out->name) || length - at < 4)
        return false;
    unsigned type = be16(data + at);
    if ((type != DNS_A && type != DNS_AAAA && type != DNS_HTTPS) ||
        be16(data + at + 2) != DNS_INTERNET)
        return false;
    out->reply = data[2] & 0x80;
    if (out->reply) {
        out->missing = (data[3] & 0x0F) == DNS_NO_SUCH_NAME;
        read_first_address(data, length, at + 4, be16(data + 6), out->address);
    }
    return true;
}

/* ---- TLS ---- */

/* Moves *at past a list that starts with its own size. */
static bool skip_list(const uint8_t *data, size_t end, size_t *at, int size_bytes)
{
    if (end - *at < (size_t)size_bytes)
        return false;
    size_t size = size_bytes == 1 ? data[*at] : be16(data + *at);
    *at += (size_t)size_bytes;
    if (end - *at < size)
        return false;
    *at += size;
    return true;
}

static bool read_server_name(const uint8_t *data, size_t length, char *name)
{
    /* list size, type 0 for a host name, name size, name */
    if (length < 5 || data[2] != 0 || be16(data + 3) > length - 5)
        return false;
    size_t size = be16(data + 3), n = 0;
    for (size_t i = 0; i < size; i++)
        if (!add_char(name, &n, data[5 + i]))
            return false;
    return n > 0;
}

HelloResult hello_read(const uint8_t *data, size_t length, char name[SITE_NAME_LEN])
{
    name[0] = '\0';
    /* A handshake record of SSL 3 or TLS, holding a ClientHello */
    if (length < 1 || data[0] != 22 || (length > 1 && data[1] != 3) ||
        (length > 5 && data[5] != 1))
        return HELLO_NONE;
    if (length < 9)
        return HELLO_MORE;
    size_t record = be16(data + 3), hello = (size_t)data[6] << 16 | be16(data + 7);
    if (record < 4 || hello > record - 4)
        return HELLO_NONE;
    size_t end = 9 + hello, at = 9 + 2 + 32; /* version and random bytes */
    if (length < end)
        return HELLO_MORE;

    if (at > end || !skip_list(data, end, &at, 1) || /* session */
        !skip_list(data, end, &at, 2) ||             /* ciphers */
        !skip_list(data, end, &at, 1))               /* compression */
        return HELLO_NONE;
    if (end - at < 2)
        return HELLO_UNNAMED;
    at += 2;
    while (end - at >= 4) {
        unsigned type = be16(data + at), size = be16(data + at + 2);
        at += 4;
        if (end - at < size)
            return HELLO_NONE;
        if (type == 0)
            return read_server_name(data + at, size, name) ? HELLO_NAMED : HELLO_NONE;
        at += size;
    }
    return HELLO_UNNAMED;
}
