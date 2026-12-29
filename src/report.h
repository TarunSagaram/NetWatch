/*
 * Turns a finished scan into a report with a risk rating, as a web page or a
 * PDF. No GTK.
 */
#ifndef REPORT_H
#define REPORT_H

#include "checker.h"

#include <glib.h>

typedef struct {
    guint16 port;
    double latency_ms;
    const char *usual;      /* the name registered for the port number, or "" */
    const PortCheck *check; /* NULL if it was not asked what it runs */
    gboolean checking;      /* it is being asked right now */
} ReportPort;

typedef struct {
    const char *target, *address; /* what the user typed, and what it stands for */
    GDateTime *when;
    double seconds;
    guint first, last;
    guint open, closed, filtered, failed;
    gboolean stopped;
    ReportPort *ports; /* the open ones */
    guint n_ports;
} ReportScan;

/* One thing that needs attention. */
typedef struct {
    Severity risk;
    guint16 port;
    char *title, *detail, *advice;
    const FlawList *flaws; /* what it is about, or NULL */
} Finding;

typedef struct {
    Severity risk; /* the worst finding's */
    char *summary;
    GPtrArray *findings; /* Finding, the most pressing first */
    GPtrArray *limits;   /* char *, what the report can't tell */
} Report;

/* The report points into the scan, which must outlive it. */
Report *report_new(const ReportScan *scan);
void report_free(Report *report);
const char *report_risk_name(Severity risk);

/* What an open port runs, for a table. Free the result. */
char *report_service(const ReportPort *port);

/* The finished files. */
GBytes *report_html(const ReportScan *scan);
GBytes *report_pdf(const ReportScan *scan);

#define REPORT_MAX_FLAWS 10 /* listed per finding, the most pressing first */
#define REPORT_RATING_NOTE \
    "The rating is that of the most serious finding. Known flaws are rated by the highest " \
    "severity in the National Vulnerability Database, or Critical if one is used in real " \
    "attacks. Risky services are rated by how much they give away when they can be reached. " \
    "It is a guide to what to look at first, not proof that a system is safe or broken into."

#endif
