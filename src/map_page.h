/*
 * The network map screen: finds the devices on a network and shows them.
 *
 * Signal "scan-device" (const char *address): the user wants a full scan of it.
 */
#ifndef MAP_PAGE_H
#define MAP_PAGE_H

#include <adwaita.h>

#define MAP_TYPE_PAGE (map_page_get_type())
G_DECLARE_FINAL_TYPE(MapPage, map_page, MAP, PAGE, AdwBin)

GtkWidget *map_page_new(void);

/* Stacks the list below the map, for narrow windows. */
void map_page_set_narrow(MapPage *page, gboolean narrow);

#endif
