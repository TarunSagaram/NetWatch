/* Finds out in the background what open ports run and which flaws are known. */
#ifndef CHECKER_H
#define CHECKER_H

#include "flaws.h"
#include "scanner.h"
#include "service.h"

#include <glib.h>

typedef enum {
    CHECK_LOOKING_UP, /* the program is known, its flaws are on their way */
    CHECK_DONE,
    CHECK_NO_VERSION, /* nothing precise enough to look up */
    CHECK_FAILED,     /* the database could not be reached */
} CheckState;

/* What is known about one port. Never changes once it has been handed out. */
typedef struct {
    guint16 port;
    CheckState state;
    Service service;
    FlawList flaws; /* sorted */
    char *error;    /* CHECK_FAILED only */
} PortCheck;

PortCheck *port_check_ref(PortCheck *check);
void port_check_unref(PortCheck *check);

/* Called on the main thread, once or twice per port. */
typedef void (*CheckerFn)(PortCheck *check, gpointer user);

typedef struct Checker Checker;

Checker *checker_new(const ScanTarget *target, const char *host, CheckerFn on_check,
                     gpointer user);
void checker_add(Checker *checker, guint16 port);

/* Stops the work. on_check is not called again. Never blocks. */
void checker_cancel(Checker *checker);

#endif
