/* Spots attacks in a stream of decoded packets: port scans, floods of new
 * connections, and a second device answering for the router (ARP spoofing). Also
 * raises an alert for whatever the user's own rules describe.
 * No GTK and no libpcap. Time comes from the packets, and memory use is fixed
 * however much traffic arrives, so a flood cannot exhaust it. */
#ifndef ATTACK_WATCH_H
#define ATTACK_WATCH_H

#include <sys/time.h>

#include "decode.h"
#include "rules.h"

#define SCAN_PORTS 20       /* this many different ports on one machine... */
#define SCAN_SECONDS 10     /* ...tried by one address within this time */
#define FLOOD_CONNECTIONS 500 /* this many connection attempts to one port... */
#define FLOOD_SECONDS 5       /* ...within this time */
#define ALERT_QUIET_SECONDS 30 /* after this long, a repeat is a new alert */
#define ALERT_MAX 200          /* the oldest alert makes room for a new one */
#define FLOOD_SOURCES 256      /* different senders are counted up to here */
#define RULE_PAIRS 10          /* one rule's alerts for different addresses; the rest share one */
#define MAC_LEN 6

typedef enum { ALERT_SCAN, ALERT_FLOOD, ALERT_ROUTER, ALERT_RULE } AlertKind;
#define ALERT_KINDS 4

typedef struct {
    unsigned id; /* never reused */
    AlertKind kind;
    /* Scan and flood: who, and for a flood the first one seen. Rule: the sender, or
     * empty for an alert that many addresses share. */
    char source[ADDR_LEN];
    char target[ADDR_LEN]; /* the machine attacked, the router, or a rule's receiver */
    uint16_t port;         /* flood and rule; for a rule 0 if there is not just one */
    unsigned long count;   /* different ports, connection attempts, false claims or matches */
    unsigned sources;      /* flood only, at most FLOOD_SOURCES */
    uint8_t known_mac[MAC_LEN], claimed_mac[MAC_LEN]; /* router only */
    RuleName rule;     /* rule only, like the next two */
    Protocol protocol;
    bool by_search;    /* set off by this app's own search for devices */
    struct timeval first, last;
} Alert;

typedef struct AttackWatch AttackWatch;

AttackWatch *attack_watch_new(void);
void attack_watch_free(AttackWatch *watch);

/* Which address is the router, or NULL if there is none. Without a mac, the first
 * device seen answering for it is taken to be the real one. */
void attack_watch_set_router(AttackWatch *watch, const char *address, const uint8_t *mac);

/* Takes over the rules, and frees the ones before. NULL is allowed. */
void attack_watch_set_rules(AttackWatch *watch, RuleSet *rules);

/* While this app searches for devices: tells whether a packet belongs to the search.
 * Rules that such packets set off get alerts of their own. NULL when it is over. */
typedef bool (*SearchCheck)(const PacketInfo *info, const uint8_t *data, void *user);
void attack_watch_set_search(AttackWatch *watch, SearchCheck check, void *user);

/* data is the whole packet that info describes. */
void attack_watch_packet(AttackWatch *watch, const PacketInfo *info, const uint8_t *data,
                         struct timeval time);

/* Forgets every alert. An attack that is still going on raises a new one. */
void attack_watch_clear(AttackWatch *watch);

/* Oldest first. Pointers stay valid until the next packet. */
size_t attack_watch_count(const AttackWatch *watch);
const Alert *attack_watch_alert(const AttackWatch *watch, size_t index);

/* What to tell the user: a short headline, then a sentence or two of detail. */
void alert_title(const Alert *alert, char *text, size_t size);
void alert_detail(const Alert *alert, char *text, size_t size);

/* The capture filter that keeps the packets this needs and skips the rest. It
 * depends on the rules. */
#define ATTACK_FILTER_LEN 256
void attack_watch_filter(const AttackWatch *watch, char text[ATTACK_FILTER_LEN]);

#endif
