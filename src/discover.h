/*
 * Finds the devices on a network, with their names, makers and open ports.
 * Needs no special rights: it opens ordinary connections, and then asks Linux
 * which devices answered on the cable or Wi-Fi, so that devices that ignore
 * connections are found too. No GTK.
 */
#ifndef DISCOVER_H
#define DISCOVER_H

#include "lan.h"

#include <stdatomic.h>

/* One fewer than what counts as a port scan in attack_watch.h: a map is a look
 * around, and should not set off an alarm here or on someone else's network. */
#define DEVICE_PORTS 19
extern const uint16_t discover_ports[DEVICE_PORTS];

typedef struct {
    uint32_t address;
    bool is_self, is_router;
    bool has_mac; /* never for devices behind another router */
    uint8_t mac[6];
    char maker[64], name[64]; /* empty when unknown */
    uint16_t open[DEVICE_PORTS]; /* ascending */
    unsigned n_open;
    bool only_heard; /* by listening, which checks no ports; see device_watch.h */
} Device;

typedef enum {
    KIND_UNKNOWN, KIND_SELF, KIND_ROUTER, KIND_PRINTER, KIND_CAMERA, KIND_TV, KIND_PHONE,
    KIND_COMPUTER,
} DeviceKind;

/* A guess from what is known. Never a fact, except for the first two. */
DeviceKind device_kind(const Device *device);

typedef enum { STAGE_LOOKING, STAGE_WAITING, STAGE_NAMES, STAGE_PORTS } DiscoverStage;

typedef struct {
    /* A new device, or more about one that was reported before. */
    void (*device)(const Device *device, void *user);
    void (*stage)(DiscoverStage stage, void *user);
    void *user;
} DiscoverEvents;

/* Blocks until done, and calls the events on this thread. Setting *cancel from
 * another thread stops it early. Returns 0, or a negative errno. */
int discover_run(const AddressRange *range, const DiscoverEvents *events,
                 const atomic_bool *cancel);

#endif
