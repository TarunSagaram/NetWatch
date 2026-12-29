/* The alerts screen: watches live traffic and warns about attacks. */
#ifndef ALERTS_PAGE_H
#define ALERTS_PAGE_H

#include "map_page.h"
#include "scanner_page.h"

#define ALERTS_TYPE_PAGE (alerts_page_get_type())
G_DECLARE_FINAL_TYPE(AlertsPage, alerts_page, ALERTS, PAGE, AdwBin)

GtkWidget *alerts_page_new(void);

/* Shows the number of unseen alerts on this page's tab. */
void alerts_page_set_tab(AlertsPage *page, AdwViewStackPage *tab);

/* Lets the page tell this app's own scans and searches from an attack. */
void alerts_page_follow_scans(AlertsPage *page, ScannerPage *scanner);
void alerts_page_follow_searches(AlertsPage *page, MapPage *map);

void alerts_page_set_narrow(AlertsPage *page, gboolean narrow);

#endif
