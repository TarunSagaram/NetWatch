/* Keeps a list of the sites seen in DNS lookups and HTTPS connections.
 * No GTK and no libpcap. Memory is bounded however much traffic arrives. */
#ifndef SITE_WATCH_H
#define SITE_WATCH_H

#include <sys/time.h>

#include "site_names.h"

#define SITE_WATCH_MAX 2000 /* sites kept; the one not seen for longest goes first */

typedef struct {
    unsigned id;     /* grows with each new site */
    unsigned change; /* differs after each update */
    char name[SITE_NAME_LEN];
    char address[ADDR_LEN];
    bool missing; /* the last lookup said that there is no such name */
    unsigned long lookups;
    unsigned long connections; /* over HTTPS */
    struct timeval last;
} Site;

typedef struct SiteWatch SiteWatch;

/* The packets it needs, as a pcap filter. */
extern const char site_watch_filter[];

SiteWatch *site_watch_new(void); /* NULL if out of memory */
void site_watch_free(SiteWatch *watch);
void site_watch_clear(SiteWatch *watch);

/* data is the whole packet that info describes. */
void site_watch_packet(SiteWatch *watch, const PacketInfo *info, const uint8_t *data,
                       struct timeval time);

/* Sites are ordered by id. */
size_t site_watch_count(const SiteWatch *watch);
const Site *site_watch_site(const SiteWatch *watch, size_t index);

/* Differs whenever any site has changed. */
unsigned site_watch_change(const SiteWatch *watch);

#endif
