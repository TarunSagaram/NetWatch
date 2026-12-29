/* Checks one website's certificate and encryption, and shows what it found. */
#ifndef CERTIFICATE_VIEW_H
#define CERTIFICATE_VIEW_H

#include <adwaita.h>

#define CERTIFICATE_TYPE_VIEW (certificate_view_get_type())
G_DECLARE_FINAL_TYPE(CertificateView, certificate_view, CERTIFICATE, VIEW, AdwBin)

GtkWidget *certificate_view_new(void);

/* Starts checking a site. A check that is still running is dropped. */
void certificate_view_check(CertificateView *view, const char *site);

void certificate_view_set_narrow(CertificateView *view, gboolean narrow);

#endif
