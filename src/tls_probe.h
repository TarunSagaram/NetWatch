/* Finds out which kinds of encryption a server accepts. It writes the first message
 * of a TLS connection itself, offering one kind at a time, and reads what the server
 * picks. Libraries can't do this: they no longer speak the old kinds. No GTK here. */
#ifndef TLS_PROBE_H
#define TLS_PROBE_H

#include <gio/gio.h>

typedef enum {
    OFFER_SSL3,
    OFFER_TLS10,
    OFFER_TLS11,
    OFFER_TLS12,
    OFFER_TLS13,
    OFFER_RC4,
    OFFER_3DES,
    OFFER_BROKEN, /* no encryption, no identity check, or keys of 56 bits or less */
    OFFER_DHE,    /* to see the size of the server's Diffie-Hellman numbers */
    TLS_OFFERS
} TlsOffer;

typedef enum { ANSWER_UNKNOWN, ANSWER_NO, ANSWER_YES } TlsAnswer;

typedef struct {
    TlsAnswer answer;
    guint16 version; /* 0x0303 is TLS 1.2 */
    guint16 cipher;
    unsigned dh_bits;     /* for OFFER_DHE */
    GPtrArray *chain;     /* GBytes in DER form, the site's own first; empty in TLS 1.3 */
} TlsReply;

/* Appends a ClientHello. host is NULL when there is no name to ask for. */
void tls_write_hello(GByteArray *out, TlsOffer offer, const char *host);

/* Reads what a server sent so far. Returns FALSE if more is needed. */
gboolean tls_read_reply(const guint8 *data, gsize length, TlsOffer offer, TlsReply *out);

/* Makes one connection. Blocks for up to some seconds. */
void tls_probe(GSocketAddress *address, const char *host, TlsOffer offer, GCancellable *cancel,
               TlsReply *out);

void tls_reply_clear(TlsReply *reply);

/* What is wrong with a cipher that OFFER_BROKEN got accepted. */
const char *tls_cipher_problem(guint16 cipher);

#endif
