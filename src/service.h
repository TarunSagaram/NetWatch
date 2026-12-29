/*
 * Works out which program is behind an open port from the bytes it sends.
 * The bytes come from a stranger, so nothing in them is trusted.
 */
#ifndef SERVICE_H
#define SERVICE_H

#include <stdbool.h>
#include <stddef.h>

#define SERVICE_MAX_SOFTWARE 4

typedef struct {
    char name[40];          /* "OpenSSH" */
    char version[24];       /* "9.6", or empty when it is not shown */
    char update[16];        /* "p1", for programs that number patches apart */
    const char *products[2]; /* "vendor:product" in the NVD; NULL if not covered */
} Software;

typedef struct {
    char protocol[16]; /* "SSH", or empty when nothing was recognised */
    bool tls;          /* it was reached through an encrypted connection */
    Software software[SERVICE_MAX_SOFTWARE]; /* the main program is first */
    int n_software;
    /* The Linux distribution that built it, or NULL. These often fix flaws
     * without changing the version number. */
    const char *distro;
} Service;

/* What to try next to learn more. */
typedef enum {
    SERVICE_KNOWN,
    SERVICE_UNKNOWN,
    SERVICE_WANTS_TLS,       /* it only answers encrypted connections */
    SERVICE_ASK_REDIS,       /* "INFO server" shows the version */
    SERVICE_ASK_MEMCACHED,   /* "version" shows the version */
} ServiceNext;

/* Fills in *service from the first bytes a server sent. */
ServiceNext service_identify(Service *service, const char *data, size_t len);

/* Writes "OpenSSH 9.6p1", or just the protocol, or "". */
void service_describe(const Service *service, char *buf, size_t len);
void software_describe(const Software *software, char *buf, size_t len);

/* Writes the name that the NVD knows this version by. Returns false when there
 * is no version or the program is not covered. which is 0 or 1. */
bool software_cpe(const Software *software, int which, char *buf, size_t len);

#endif
