/* Asks an open port what program it runs. Needs GIO, but no GUI. */
#ifndef SERVICE_PROBE_H
#define SERVICE_PROBE_H

#include "scanner.h"
#include "service.h"

#include <gio/gio.h>

/* Blocks for a few seconds at most per connection, and sends nothing but
 * harmless questions. host is the name the user typed. */
void service_probe(const ScanTarget *target, guint16 port, const char *host,
                   GCancellable *cancel, Service *service);

#endif
