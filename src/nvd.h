/*
 * Looks software versions up in the US National Vulnerability Database.
 * Only the program's name and version are sent, never the scanned address.
 */
#ifndef NVD_H
#define NVD_H

#include "flaws.h"
#include "service.h"

#include <gio/gio.h>

/* The notice that the NVD asks programs to show. */
#define NVD_NOTICE \
    "This product uses the NVD API but is not endorsed or certified by the NVD."

/* Adds the known flaws of one program. Blocks, and may wait to respect the
 * NVD's limit on requests, so call it from a single background thread.
 * Replies are kept on disk for a day. */
gboolean nvd_add_flaws(FlawList *list, const Software *software, GCancellable *cancel,
                       GError **error);

#endif
