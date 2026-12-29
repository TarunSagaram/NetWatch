/*
 * A picture of a network: the router in the middle and every device around it.
 * Each device is a button, so the map also works with a keyboard.
 *
 * Signal "device-chosen" (guint address): the user picked a device.
 */
#ifndef NETWORK_MAP_H
#define NETWORK_MAP_H

#include "discover.h"

#include <adwaita.h>

#define NETWORK_TYPE_MAP (network_map_get_type())
G_DECLARE_FINAL_TYPE(NetworkMap, network_map, NETWORK, MAP, GtkWidget)

GtkWidget *network_map_new(void);
void network_map_clear(NetworkMap *map);

/* Adds a device, or updates the one with the same address. */
void network_map_put(NetworkMap *map, const Device *device);

/* Makes a device glow, because it was just heard, or stops that. */
void network_map_set_glow(NetworkMap *map, guint32 address, gboolean glow);

/* Marks one device, or none for 0. */
void network_map_choose(NetworkMap *map, guint32 address);

/* The name, or else the address. */
const char *device_label(const Device *device, char buffer[LAN_ADDRESS_LEN]);
const char *device_icon(DeviceKind kind);

#endif
