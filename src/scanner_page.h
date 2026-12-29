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
 *   "ports-asked" ()
 *       The open ports have been asked what they run, or that was cut short.
 *       Only follows a "scan-finished" at which scanner_page_is_asking() is TRUE.
 */
#ifndef SCANNER_PAGE_H
#define SCANNER_PAGE_H

#include <adwaita.h>

#define SCANNER_TYPE_PAGE (scanner_page_get_type())
G_DECLARE_FINAL_TYPE(ScannerPage, scanner_page, SCANNER, PAGE, AdwBin)

GtkWidget *scanner_page_new(void);

/* Scans this address with the chosen options, after stopping a scan that is
 * still running. */
void scanner_page_scan(ScannerPage *page, const char *address);

/* Whether it is connecting to the open ports of the last scan again, to ask what
 * they run. */
gboolean scanner_page_is_asking(ScannerPage *page);

/* Stacks the form above the results, for narrow windows. */
void scanner_page_set_narrow(ScannerPage *page, gboolean narrow);

#endif
