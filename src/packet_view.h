/* The live packet table: pick an interface, capture, inspect a packet. */
#ifndef PACKET_VIEW_H
#define PACKET_VIEW_H

#include <adwaita.h>

#define PACKET_TYPE_VIEW (packet_view_get_type())
G_DECLARE_FINAL_TYPE(PacketView, packet_view, PACKET, VIEW, AdwBin)

GtkWidget *packet_view_new(void);

/* Stacks the controls and drops the less important columns. */
void packet_view_set_narrow(PacketView *view, gboolean narrow);

#endif
