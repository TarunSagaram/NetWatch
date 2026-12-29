/*
 * The port scanner screen: a self-contained widget that owns its scan.
 *
 * Signals, both emitted on the main thread:
 *   "scan-started" (const char *address, guint first_port, guint last_port)
 *       The target is resolved and no packet has been sent. The scan waits
 *       until every handler has returned.
 *   "scan-finished" ()
 *       Follows every "scan-started", also after a stop or a failure, unless
 *       the page is destroyed first.
 */
#ifndef SCANNER_PAGE_H
#define SCANNER_PAGE_H

#include <adwaita.h>

#define SCANNER_TYPE_PAGE (scanner_page_get_type())
G_DECLARE_FINAL_TYPE(ScannerPage, scanner_page, SCANNER, PAGE, AdwBin)

GtkWidget *scanner_page_new(void);

/* Stacks the form above the results, for narrow windows. */
void scanner_page_set_narrow(ScannerPage *page, gboolean narrow);

#endif
