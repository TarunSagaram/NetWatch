/* The details of one open port: what it runs and the flaws known in it. */
#ifndef FLAW_VIEW_H
#define FLAW_VIEW_H

#include "checker.h"

#include <adwaita.h>

/* check may be NULL when the port was not checked. usual is the name
 * registered for the port number, or "". */
GtkWidget *flaw_view_new(const PortCheck *check, const char *usual, double latency_ms);

/* The CSS class that colours a severity. */
const char *flaw_view_severity_class(Severity severity);

#endif
