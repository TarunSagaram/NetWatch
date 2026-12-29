/* Learns which devices are on a network only by listening. Devices announce
 * themselves when they join and now and then after that:
 *   - ARP: "who has this address? Tell me", and "this address is mine"
 *   - DHCP: a device asks the router for an address, often giving its name
 *   - mDNS: a device tells its name and what it offers
 * No GTK and no libpcap. Memory is bounded however much traffic arrives. */
#ifndef DEVICE_WATCH_H
#define DEVICE_WATCH_H

#include <sys/time.h>

#include "decode.h"
#include "lan.h"

#define DEVICE_WATCH_MAX 512 /* when it is full, no new ones are added */

enum { HEARD_ARP = 1, HEARD_DHCP = 2, HEARD_MDNS = 4 };

typedef struct {
    uint32_t address;
    unsigned heard; /* HEARD_ values; 0 for a device that was not heard yet */
    bool has_mac;
    uint8_t mac[6];
    bool mac_is_guess; /* who sent the frame, not what the device said */
    bool maker_known; /* it was looked up, though maker can still be empty */
    char maker[64], name[64]; /* empty when unknown */
    bool name_is_known; /* from device_watch_add(), so that no message changes it */
    struct timeval last;
    unsigned change; /* differs after each update of anything but the time */
    unsigned turn;   /* grows with each packet; the last one that was about it */
} HeardDevice;

typedef struct DeviceWatch DeviceWatch;

/* The packets it needs, as a pcap filter. */
extern const char device_watch_filter[];

/* Only devices with an address in the range are kept. NULL if out of memory. */
DeviceWatch *device_watch_new(const AddressRange *range);
void device_watch_free(DeviceWatch *watch);

/* Adds a device that is known to be there without having been heard, such as this
 * computer. mac may be NULL. */
void device_watch_add(DeviceWatch *watch, uint32_t address, const uint8_t *mac, const char *name);

/* data is the whole packet that info describes. */
void device_watch_packet(DeviceWatch *watch, const PacketInfo *info, const uint8_t *data,
                         struct timeval time);

/* Makers are looked up by the caller, because that takes a while. Returns false
 * if there is none left to look up. */
bool device_watch_needs_maker(const DeviceWatch *watch, uint8_t mac[6]);
void device_watch_set_maker(DeviceWatch *watch, const uint8_t mac[6], const char *maker);

/* In the order in which they were first noticed. */
size_t device_watch_count(const DeviceWatch *watch);
const HeardDevice *device_watch_device(const DeviceWatch *watch, size_t index);

#endif
