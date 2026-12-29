/* Works out what happened to each scanned port from the packets on the wire.
 * No GTK and no libpcap: feed it decoded packets. */
#ifndef SCAN_WATCH_H
#define SCAN_WATCH_H

#include <sys/time.h>

#include "decode.h"

typedef enum {
    VERDICT_WAITING,  /* SYN sent, nothing back yet */
    VERDICT_OPEN,     /* SYN-ACK came back */
    VERDICT_CLOSED,   /* RST came back */
    VERDICT_REJECTED, /* an ICMP "unreachable" came back, usually from a firewall */
    VERDICT_SILENT    /* the scan ended with no reply: filtered, or the host is down */
} Verdict;

#define VERDICT_COUNT 5
#define WATCH_STEPS 8

typedef struct {
    uint16_t port;
    uint16_t probe_port; /* our side of the connection */
    Verdict verdict;
    struct timeval sent;
    double reply_ms; /* negative until a reply arrives */
    struct {
        bool from_target;
        const char *name;
    } steps[WATCH_STEPS];
    int step_count;
} PortStory;

typedef struct ScanWatch ScanWatch;

/* target is the numeric address being scanned. */
ScanWatch *scan_watch_new(const char *target, uint16_t first_port, uint16_t last_port);
void scan_watch_free(ScanWatch *watch);

/* Returns the port whose story changed, or 0 if the packet is not part of the scan. */
uint16_t scan_watch_packet(ScanWatch *watch, const PacketInfo *info, struct timeval time);

/* Marks every port still waiting as silent. */
void scan_watch_finish(ScanWatch *watch);

/* NULL if no probe to this port was seen. */
const PortStory *scan_watch_port(const ScanWatch *watch, uint16_t port);

/* How many ports have each verdict, indexed by Verdict. */
const unsigned *scan_watch_counts(const ScanWatch *watch);

const char *verdict_name(Verdict verdict);

/* Writes e.g. "→ SYN  ← RST-ACK". */
void port_story_exchange(const PortStory *story, char *text, size_t size);

/* The capture filter that covers a scan. Returns false if text is too small. */
bool scan_watch_filter(const char *target, uint16_t first_port, uint16_t last_port, char *text,
                       size_t size);

#endif
