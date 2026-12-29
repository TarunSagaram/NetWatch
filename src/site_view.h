/* A live list of the sites that appear in DNS lookups and HTTPS connections.
 * Emits "site-chosen" with a name when the user picks one. */
#ifndef SITE_VIEW_H
#define SITE_VIEW_H

#include <adwaita.h>

#define SITE_TYPE_VIEW (site_view_get_type())
G_DECLARE_FINAL_TYPE(SiteView, site_view, SITE, VIEW, AdwBin)

GtkWidget *site_view_new(void);
void site_view_set_narrow(SiteView *view, gboolean narrow);

#endif
