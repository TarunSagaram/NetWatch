#include "lan.h"

#include "net.h"
#include "router.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void lan_address_text(uint32_t address, char text[LAN_ADDRESS_LEN])
{
    struct in_addr in = { .s_addr = htonl(address) };
    inet_ntop(AF_INET, &in, text, LAN_ADDRESS_LEN);
}

const char *lan_parse_range(const char *text, AddressRange *range)
{
    char address[LAN_ADDRESS_LEN];
    int bits = 32;
    const char *slash = strchr(text, '/');
    size_t len = slash ? (size_t)(slash - text) : strlen(text);
    struct in_addr in;

    if (len >= sizeof address)
        return "Enter a network such as 192.168.1.0/24";
    memcpy(address, text, len);
    address[len] = '\0';
    if (inet_pton(AF_INET, address, &in) != 1)
        return "Enter a network such as 192.168.1.0/24";
    if (slash) {
        char *end;
        long value = strtol(slash + 1, &end, 10);
        if (slash[1] < '0' || slash[1] > '9' || *end != '\0' || value > 32)
            return "The number after the slash goes from 22 to 32";
        if (value < 22)
            return "That network is too large. Use /22 or higher, which is up to 1,024 addresses";
        bits = (int)value;
    }
    uint32_t mask = UINT32_MAX << (32 - bits); /* bits is at least 22 */
    range->first = ntohl(in.s_addr) & mask;
    range->last = range->first | ~mask;
    if (bits < 31) {
        range->first++;
        range->last--;
    }
    return NULL;
}

bool lan_suggest(char *range, size_t size)
{
    LanInterface lans[16];
    size_t n = lan_interfaces(lans, 16), best = 0;
    Router router;

    if (n == 0)
        return false;
    if (router_find(&router))
        for (size_t i = 0; i < n; i++)
            if (strcmp(lans[i].device, router.device) == 0) {
                best = i;
                break;
            }
    uint32_t mask = lans[best].mask | 0xFFFFFF00;
    char text[LAN_ADDRESS_LEN];
    lan_address_text(lans[best].address & mask, text);
    snprintf(range, size, "%s/%d", text, __builtin_popcount(mask));
    return true;
}

/* ---- Makers ---- */

bool lan_mac_is_random(const uint8_t mac[6])
{
    return mac[0] & 0x02;
}

void lan_find_makers(MakerQuery *queries, size_t n)
{
    char line[256], prefix[13] = "";

    for (size_t i = 0; i < n; i++) {
        queries[i].maker[0] = '\0';
        queries[i].digits = 0;
    }
    FILE *file = n > 0 ? lan_open_makers() : NULL;
    if (!file)
        return;
    /* Entries look like "OUI:00155D*" and then " ID_OUI_FROM_DATABASE=Microsoft".
     * Small makers share the first six digits, so the longest match counts. */
    while (fgets(line, sizeof line, file)) {
        static const char key[] = " ID_OUI_FROM_DATABASE=";
        if (sscanf(line, "OUI:%12[0-9A-F]*", prefix) == 1)
            continue;
        if (strncmp(line, key, sizeof key - 1) != 0)
            continue;
        const char *maker = line + sizeof key - 1;
        int digits = (int)strlen(prefix);
        for (size_t i = 0; i < n; i++) {
            const uint8_t *m = queries[i].mac;
            char mac[13];
            if (digits <= queries[i].digits)
                continue;
            snprintf(mac, sizeof mac, "%02X%02X%02X%02X%02X%02X", m[0], m[1], m[2], m[3], m[4],
                     m[5]);
            if (strncmp(mac, prefix, (size_t)digits) != 0)
                continue;
            queries[i].digits = digits;
            snprintf(queries[i].maker, sizeof queries[i].maker, "%.*s",
                     (int)strcspn(maker, "\r\n"), maker);
        }
    }
    fclose(file);
}
