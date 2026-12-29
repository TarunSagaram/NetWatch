/* The websites screen: the sites being contacted, and a check of one site. */
#ifndef WEBSITES_PAGE_H
#define WEBSITES_PAGE_H

#include <adwaita.h>

#define WEBSITES_TYPE_PAGE (websites_page_get_type())
G_DECLARE_FINAL_TYPE(WebsitesPage, websites_page, WEBSITES, PAGE, AdwBin)

GtkWidget *websites_page_new(void);
void websites_page_set_narrow(WebsitesPage *page, gboolean narrow);

#endif
