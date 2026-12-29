#include "device_watch.h"

#include "names.h"

#include <stdlib.h>
#include <string.h>

#define MDNS_PORT 5353
#define DHCP_SERVER_PORT 67
#define DHCP_CLIENT_PORT 68
#define DHCP_OPTIONS 240 /* where they start, after the magic number */
#define MAX_NAMES 64
/* Some routers and virtual networks answer for every address there is. After this
 * many addresses, answers from the same device add no more. */
#define MAX_ANSWERED 3

const char device_watch_filter[] = "arp or udp port 5353 or udp port 67";

/* The name a device gave while asking for an address, which it does not have yet. */
typedef struct {
    bool used;
    uint8_t mac[6];
    char name[64];
} DhcpName;

struct DeviceWatch {
    AddressRange range;
    HeardDevice devices[DEVICE_WATCH_MAX];
    size_t count;
    unsigned change, turn;
    DhcpName names[MAX_NAMES];
    size_t next_name; /* the oldest makes room for a new one */
};

DeviceWatch *device_watch_new(const AddressRange *range)
{
    DeviceWatch *w = calloc(1, sizeof *w);
    if (w)
        w->range = *range;
    return w;
}

void device_watch_free(DeviceWatch *w)
{
    free(w);
}

/* ---- Devices ---- */

static HeardDevice *find_or_add(DeviceWatch *w, uint32_t address)
{
    if (address < w->range.first || address > w->range.last)
        return NULL;
    for (size_t i = 0; i < w->count; i++)
        if (w->devices[i].address == address)
            return &w->devices[i];
    if (w->count == DEVICE_WATCH_MAX)
        return NULL;
    HeardDevice *device = &w->devices[w->count++];
    memset(device, 0, sizeof *device);
    device->address = address;
    device->change = ++w->change;
    return device;
}

/* Not empty, and not a group of devices. */
static bool is_device_mac(const uint8_t mac[6])
{
    static const uint8_t none[6];
    return !(mac[0] & 1) && memcmp(mac, none, 6) != 0;
}

static void set_mac(DeviceWatch *w, HeardDevice *device, const uint8_t mac[6])
{
    if (device->has_mac && memcmp(device->mac, mac, 6) == 0) {
        device->mac_is_guess = false;
        return;
    }
    if (device->has_mac && !device->mac_is_guess) { /* the address went to another device */
        if (!device->name_is_known)
            device->name[0] = '\0';
        device->heard = 0;
    }
    memcpy(device->mac, mac, 6);
    device->has_mac = true;
    device->mac_is_guess = false;
    device->maker_known = false;
    device->maker[0] = '\0';
    device->change = ++w->change;
}

static void set_name(DeviceWatch *w, HeardDevice *device, const char *name)
{
    if (device->name_is_known || strcmp(device->name, name) == 0)
        return;
    snprintf(device->name, sizeof device->name, "%s", name);
    device->change = ++w->change;
}

static void set_heard(DeviceWatch *w, HeardDevice *device, unsigned how, struct timeval time)
{
    if (!(device->heard & how)) {
        device->heard |= how;
        device->change = ++w->change;
    }
    device->last = time;
    device->turn = ++w->turn;
}

static const DhcpName *find_dhcp_name(const DeviceWatch *w, const uint8_t mac[6])
{
    for (size_t i = 0; i < MAX_NAMES; i++)
        if (w->names[i].used && memcmp(w->names[i].mac, mac, 6) == 0)
            return &w->names[i];
    return NULL;
}

/* A device said that it has this address, and gave its hardware address too. */
static void hear(DeviceWatch *w, uint32_t address, const uint8_t mac[6], unsigned how,
                 struct timeval time)
{
    HeardDevice *device = is_device_mac(mac) ? find_or_add(w, address) : NULL;
    if (!device)
        return;
    set_mac(w, device, mac);
    set_heard(w, device, how, time);
    const DhcpName *dhcp = find_dhcp_name(w, mac);
    if (dhcp && !(device->heard & HEARD_DHCP))
        set_heard(w, device, HEARD_DHCP, time);
    if (dhcp && !device->name[0])
        set_name(w, device, dhcp->name);
}

void device_watch_add(DeviceWatch *w, uint32_t address, const uint8_t *mac, const char *name)
{
    HeardDevice *device = find_or_add(w, address);
    if (!device)
        return;
    if (mac)
        set_mac(w, device, mac);
    if (name && name[0]) {
        set_name(w, device, name);
        device->name_is_known = true;
    }
    device->turn = ++w->turn;
}

/* ---- What they say ---- */

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static bool read_address(const char *text, uint32_t *address)
{
    unsigned a, b, c, d;
    if (sscanf(text, "%3u.%3u.%3u.%3u", &a, &b, &c, &d) != 4)
        return false; /* IPv6 */
    *address = a << 24 | b << 16 | c << 8 | d;
    return true;
}

static void read_arp(DeviceWatch *w, const PacketInfo *info, struct timeval time)
{
    uint32_t address;
    /* A device that is only checking whether an address is free gives 0.0.0.0,
     * which is never in the range. */
    if (!info->has_arp_mac || !read_address(info->src, &address))
        return;
    if (info->arp_is_answer && strcmp(info->src, info->dst) != 0) {
        size_t others = 0;
        for (size_t i = 0; i < w->count; i++)
            others += w->devices[i].address != address && w->devices[i].has_mac &&
                      memcmp(w->devices[i].mac, info->arp_mac, 6) == 0;
        if (others >= MAX_ANSWERED)
            return;
    }
    hear(w, address, info->arp_mac, HEARD_ARP, time);
}

static void read_mdns(DeviceWatch *w, const PacketInfo *info, const uint8_t *payload, size_t len,
                      struct timeval time)
{
    uint32_t address;
    char name[64];
    HeardDevice *device;
    if (!read_address(info->src, &address) || !(device = find_or_add(w, address)))
        return;
    /* What a device says about itself in ARP counts more than who sent the frame,
     * because a Wi-Fi extender can put its own address there. */
    if (!device->has_mac && info->has_link_mac && is_device_mac(info->link_mac)) {
        set_mac(w, device, info->link_mac);
        device->mac_is_guess = true;
    }
    set_heard(w, device, HEARD_MDNS, time);
    if (names_read_mdns(payload, len, address, name, sizeof name))
        set_name(w, device, name);
}

static void remember_name(DeviceWatch *w, const uint8_t mac[6], const uint8_t *text, size_t len)
{
    char name[64];
    if (len >= sizeof name)
        len = sizeof name - 1;
    memcpy(name, text, len);
    name[len] = '\0';
    if (!names_clean(name))
        return;
    DhcpName *slot = (DhcpName *)find_dhcp_name(w, mac);
    if (!slot) {
        slot = &w->names[w->next_name];
        w->next_name = (w->next_name + 1) % MAX_NAMES;
    }
    slot->used = true;
    memcpy(slot->mac, mac, 6);
    memcpy(slot->name, name, sizeof name);
}

static void read_dhcp(DeviceWatch *w, const PacketInfo *info, const uint8_t *p, size_t len,
                      struct timeval time)
{
    enum { REQUEST = 3, ACK = 5, INFORM = 8 };
    static const uint8_t magic[4] = { 0x63, 0x82, 0x53, 0x63 };
    bool from_server = info->src_port == DHCP_SERVER_PORT && info->dst_port == DHCP_CLIENT_PORT;
    unsigned type = 0;

    if (len < DHCP_OPTIONS || memcmp(p + DHCP_OPTIONS - 4, magic, 4) != 0 || p[1] != 1 ||
        p[2] != 6 || p[0] != (from_server ? 2 : 1))
        return;
    const uint8_t *mac = p + 28, *name = NULL;
    size_t name_len = 0;
    if (!is_device_mac(mac))
        return;
    for (size_t at = DHCP_OPTIONS; at < len && p[at] != 255;) {
        if (p[at] == 0) { /* padding */
            at++;
            continue;
        }
        if (at + 2 > len || at + 2 + p[at + 1] > len)
            break;
        if (p[at] == 53 && p[at + 1] == 1)
            type = p[at + 2];
        if (p[at] == 12) {
            name = p + at + 2;
            name_len = p[at + 1];
        }
        at += 2u + p[at + 1];
    }
    if (from_server) {
        if (type == ACK) /* only now does the device have the address */
            hear(w, get32(p + 16), mac, HEARD_DHCP, time);
        return;
    }
    if (name)
        remember_name(w, mac, name, name_len);
    if (type == REQUEST || type == INFORM) /* 0.0.0.0 unless it is using one already */
        hear(w, get32(p + 12), mac, HEARD_DHCP, time);
}

void device_watch_packet(DeviceWatch *w, const PacketInfo *info, const uint8_t *data,
                         struct timeval time)
{
    if (info->protocol == PROTO_ARP) {
        read_arp(w, info, time);
        return;
    }
    if (info->protocol != PROTO_UDP || !info->has_ports || info->payload_length == 0)
        return;
    const uint8_t *payload = data + info->payload_offset;
    if (info->src_port == MDNS_PORT)
        read_mdns(w, info, payload, info->payload_length, time);
    else if (info->src_port == DHCP_SERVER_PORT || info->dst_port == DHCP_SERVER_PORT)
        read_dhcp(w, info, payload, info->payload_length, time);
}

/* ---- Makers ---- */

bool device_watch_needs_maker(const DeviceWatch *w, uint8_t mac[6])
{
    for (size_t i = 0; i < w->count; i++)
        if (w->devices[i].has_mac && !w->devices[i].maker_known) {
            memcpy(mac, w->devices[i].mac, 6);
            return true;
        }
    return false;
}

void device_watch_set_maker(DeviceWatch *w, const uint8_t mac[6], const char *maker)
{
    for (size_t i = 0; i < w->count; i++) {
        HeardDevice *device = &w->devices[i];
        if (!device->has_mac || memcmp(device->mac, mac, 6) != 0)
            continue;
        device->maker_known = true;
        if (strcmp(device->maker, maker) == 0)
            continue;
        snprintf(device->maker, sizeof device->maker, "%s", maker);
        device->change = ++w->change;
        device->turn = ++w->turn;
    }
}

size_t device_watch_count(const DeviceWatch *w)
{
    return w->count;
}

const HeardDevice *device_watch_device(const DeviceWatch *w, size_t index)
{
    return &w->devices[index];
}
