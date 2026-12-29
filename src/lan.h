/* What Linux knows about the networks this computer is on: its own addresses,
 * the devices it has just talked to, and who made them. IPv4. No GTK. */
#ifndef LAN_H
#define LAN_H

#include <net/if.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* IPv4 addresses are plain numbers here, so 10.0.0.1 + 1 is 10.0.0.2. */
#define LAN_ADDRESS_LEN 16
#define LAN_MAX_ADDRESSES 1024 /* the largest range that can be searched */

typedef struct {
    uint32_t first, last;
} AddressRange;

void lan_address_text(uint32_t address, char text[LAN_ADDRESS_LEN]);

/* Reads "192.168.1.0/24" or a single address. Leaves out the two addresses of a
 * network that no device can have. Returns NULL, or what is wrong with it. */
const char *lan_parse_range(const char *text, AddressRange *range);

typedef struct {
    char device[IF_NAMESIZE];
    uint32_t address, mask;
    bool has_mac;
    uint8_t mac[6];
} LanInterface;

/* The networks this computer is connected to now, without the loopback. */
size_t lan_interfaces(LanInterface *found, size_t max);

/* The range to search first: the network that leads to the router, or the 256
 * addresses around this computer if it is larger. Returns false when offline. */
bool lan_suggest(char *range, size_t size);

/* Whether this is Linux inside Windows behind Windows' own router, where the
 * real network's devices are not neighbours. */
bool lan_is_behind_windows(void);

typedef enum {
    NEIGHBOUR_GONE,    /* Linux asked for it and got no answer */
    NEIGHBOUR_ASKING,  /* the question is on its way */
    NEIGHBOUR_OLD,     /* it was there earlier */
    NEIGHBOUR_PRESENT, /* it answered within the last seconds */
} NeighbourState;

typedef struct {
    uint32_t address;
    NeighbourState state;
    bool has_mac;
    uint8_t mac[6];
} Neighbour;

/* Devices on the same cable or Wi-Fi that Linux has a record of. */
size_t lan_neighbours(Neighbour *found, size_t max);

typedef struct {
    uint8_t mac[6];
    char maker[64]; /* filled in; empty when unknown */
    int digits;     /* used while searching */
} MakerQuery;

/* Looks hardware addresses up in the list of makers that comes with systemd. */
void lan_find_makers(MakerQuery *queries, size_t n);

/* Phones and laptops make up a random hardware address for privacy, which says
 * nothing about the maker. */
bool lan_mac_is_random(const uint8_t mac[6]);

#endif
