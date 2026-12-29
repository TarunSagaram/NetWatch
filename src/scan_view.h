/* Shows, port by port, the packets that decided a scan's result. */
#ifndef SCAN_VIEW_H
#define SCAN_VIEW_H

#include <adwaita.h>

#define SCAN_TYPE_VIEW (scan_view_get_type())
G_DECLARE_FINAL_TYPE(ScanView, scan_view, SCAN, VIEW, AdwBin)

GtkWidget *scan_view_new(void);

/* Starts capturing before it returns, so the scan's first packet is caught. */
void scan_view_begin(ScanView *view, const char *address, guint first_port, guint last_port);
void scan_view_end(ScanView *view);

void scan_view_set_narrow(ScanView *view, gboolean narrow);

#endif
