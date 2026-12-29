/* Spots attacks in a stream of decoded packets: port scans, floods of new
 * connections, and a second device answering for the router (ARP spoofing).
 * No GTK and no libpcap. Time comes from the packets, and memory use is fixed
 * however much traffic arrives, so a flood cannot exhaust it. */
#ifndef ATTACK_WATCH_H
#define ATTACK_WATCH_H

#include <sys/time.h>

#include "decode.h"

#define SCAN_PORTS 20       /* this many different ports on one machine... */
#define SCAN_SECONDS 10     /* ...tried by one address within this time */
#define FLOOD_CONNECTIONS 500 /* this many connection attempts to one port... */
#define FLOOD_SECONDS 5       /* ...within this time */
#define ALERT_QUIET_SECONDS 30 /* after this long, a repeat is a new alert */
#define ALERT_MAX 200          /* the oldest alert makes room for a new one */
#define FLOOD_SOURCES 256      /* different senders are counted up to here */
#define MAC_LEN 6

typedef enum { ALERT_SCAN, ALERT_FLOOD, ALERT_ROUTER } AlertKind;
#define ALERT_KINDS 3

typedef struct {
    unsigned id; /* never reused */
    AlertKind kind;
    char source[ADDR_LEN]; /* scan and flood: who; for a flood, the first one seen */
    char target[ADDR_LEN]; /* scan and flood: the machine attacked; else the router */
    uint16_t port;         /* flood only */
    unsigned long count;   /* different ports, connection attempts, or false claims */
    unsigned sources;      /* flood only, at most FLOOD_SOURCES */
    uint8_t known_mac[MAC_LEN], claimed_mac[MAC_LEN]; /* router only */
    struct timeval first, last;
} Alert;

typedef struct AttackWatch AttackWatch;

AttackWatch *attack_watch_new(void);
void attack_watch_free(AttackWatch *watch);

/* Which address is the router, or NULL if there is none. Without a mac, the first
 * device seen answering for it is taken to be the real one. */
void attack_watch_set_router(AttackWatch *watch, const char *address, const uint8_t *mac);

void attack_watch_packet(AttackWatch *watch, const PacketInfo *info, struct timeval time);

/* Forgets every alert. An attack that is still going on raises a new one. */
void attack_watch_clear(AttackWatch *watch);

/* Oldest first. Pointers stay valid until the next packet. */
size_t attack_watch_count(const AttackWatch *watch);
const Alert *attack_watch_alert(const AttackWatch *watch, size_t index);

/* What to tell the user: a short headline, then a sentence or two of detail. */
void alert_title(const Alert *alert, char *text, size_t size);
void alert_detail(const Alert *alert, char *text, size_t size);

/* The capture filter that keeps the packets this needs and skips the rest. */
extern const char attack_watch_filter[];

#endif
