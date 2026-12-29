/* The packet sniffer screen: all traffic, or just the current scan's. */
#ifndef SNIFFER_PAGE_H
#define SNIFFER_PAGE_H

#include "scanner_page.h"

#define SNIFFER_TYPE_PAGE (sniffer_page_get_type())
G_DECLARE_FINAL_TYPE(SnifferPage, sniffer_page, SNIFFER, PAGE, AdwBin)

GtkWidget *sniffer_page_new(void);

/* Explains every scan this scanner runs in the "Your scan" view. */
void sniffer_page_follow_scans(SnifferPage *page, ScannerPage *scanner);

void sniffer_page_set_narrow(SnifferPage *page, gboolean narrow);

#endif
