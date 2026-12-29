/* Checks a website's certificate and encryption, and explains what it finds.
 * No GTK here. */
#ifndef SITE_CHECK_H
#define SITE_CHECK_H

#include "certificate.h"
#include "tls_probe.h"

typedef struct {
    char *host;
    guint16 port;
    char *address;
    gint64 checked; /* Unix time */

    gboolean has_certificate;
    Certificate certificate;
    GTlsCertificateFlags trust; /* what this computer has against it */
    char *weak_signer; /* an authority in between whose signature is weak, or NULL */

    TlsAnswer offers[TLS_OFFERS];
    guint16 broken_cipher; /* what OFFER_BROKEN got */
    unsigned dh_bits;
} SiteReport;

typedef enum { FINDING_BAD, FINDING_WARNING, FINDING_NOTE, FINDING_GOOD } FindingLevel;

typedef struct {
    FindingLevel level;
    char title[96];
    char detail[320];
} Finding;

#define MAX_FINDINGS 20

/* Understands "example.com", "example.com:8443" and whole links. Free *host. */
gboolean site_check_parse(const char *text, char **host, guint16 *port, GError **error);

/* Blocks for some seconds. Returns NULL if there is no secure website there. */
SiteReport *site_check_run(const char *host, guint16 port, GCancellable *cancel, GError **error);

void site_report_free(SiteReport *report);

/* Writes what the report means, the worst first, and returns how many there are. */
int site_report_judge(const SiteReport *report, Finding findings[MAX_FINDINGS]);

#endif
