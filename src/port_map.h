/* A picture of a port range: every tile stands for one port or a run of
 * neighbouring ports, and fills in as they are checked. */
#ifndef PORT_MAP_H
#define PORT_MAP_H

#include <adwaita.h>

/* State of a port with no result yet; the others are PortState values. */
#define PORT_PENDING 0xFF

#define PORT_TYPE_MAP (port_map_get_type())
G_DECLARE_FINAL_TYPE(PortMap, port_map, PORT, MAP, GtkWidget)

GtkWidget *port_map_new(void);

/* Shows an unchecked range. */
void port_map_reset(PortMap *map, guint16 first, guint16 last);

/* Takes the latest states, indexed by port number (65536 entries). */
void port_map_update(PortMap *map, const guint8 *states);

#endif
