/* Finds site names in network traffic: in DNS messages, and in the first message
 * of an HTTPS connection, which names the site before encryption starts.
 * Pure functions: no GTK, no libpcap, no global state. */
#ifndef SITE_NAMES_H
#define SITE_NAMES_H

#include "decode.h"

#define SITE_NAME_LEN 254 /* longest DNS name, plus the terminator */

typedef struct {
    char name[SITE_NAME_LEN]; /* what was asked, in lower case */
    bool reply;
    bool missing;           /* the reply says there is no such name */
    char address[ADDR_LEN]; /* the first one in the reply, or "" */
} DnsMessage;

/* Returns false for anything but a lookup of a name's address, or its reply. */
bool dns_read(const uint8_t *data, size_t length, DnsMessage *out);

typedef enum {
    HELLO_NONE,  /* not the start of an HTTPS connection, or it is damaged */
    HELLO_MORE,  /* so far so good, but the rest is in a later packet */
    HELLO_NAMED,
    HELLO_UNNAMED /* complete, without a site name */
} HelloResult;

/* Reads a TLS ClientHello. name is set only for HELLO_NAMED. */
HelloResult hello_read(const uint8_t *data, size_t length, char name[SITE_NAME_LEN]);

#endif
