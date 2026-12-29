/* Reads known security flaws (CVEs) from a reply of the NVD's API. */
#ifndef FLAWS_H
#define FLAWS_H

#include <stdbool.h>
#include <stddef.h>

typedef enum { SEVERITY_NONE, SEVERITY_LOW, SEVERITY_MEDIUM, SEVERITY_HIGH,
               SEVERITY_CRITICAL } Severity;

typedef struct {
    char id[24];       /* "CVE-2024-6387" */
    char software[72]; /* "OpenSSH 9.6p1" */
    char *summary;
    double score;      /* CVSS, 0 to 10; 0 when not scored yet */
    Severity severity;
    bool exploited;    /* CISA lists it as used in real attacks */
    bool conditional;  /* only with some other product or system beside it */
} Flaw;

typedef struct {
    Flaw *items; /* the most pressing first, once sorted */
    size_t count;
} FlawList;

/* Adds the flaws in an API reply about one "vendor:product". A flaw that is
 * already in the list is skipped. Returns false if the reply is not usable, and
 * then the list is unchanged. */
bool flaws_add_reply(FlawList *list, const char *json, size_t len, const char *product,
                     const char *software);
void flaws_sort(FlawList *list);
void flaws_clear(FlawList *list);

/* The worst severity among flaws that are not conditional. */
Severity flaws_worst(const FlawList *list);
size_t flaws_unconditional(const FlawList *list);
const char *severity_name(Severity severity);

#endif
