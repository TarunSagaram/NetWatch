/* Recognises the packets of NetWatch's own search for devices (discover.h), so that
 * they are not taken for someone else's. No GTK and no libpcap. */
#ifndef SEARCH_TRAFFIC_H
#define SEARCH_TRAFFIC_H

#include "decode.h"
#include "lan.h"

typedef struct {
    AddressRange range;
    uint32_t own[16]; /* this computer's addresses */
    size_t n_own;
} SearchTraffic;

/* Remembers what is searched, and this computer's addresses as they are now. */
void search_traffic_begin(SearchTraffic *search, const AddressRange *range);

/* Whether the search sends such a packet, or gets it as an answer. A connection that
 * a device opens to this computer never counts. data is the whole packet. */
bool search_traffic_has(const SearchTraffic *search, const PacketInfo *info,
                        const uint8_t *data);

#endif
