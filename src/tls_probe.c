#include "tls_probe.h"

#include <string.h>

#define WAIT_S 5
#define TOTAL_WAIT_US (8 * G_USEC_PER_SEC) /* a slow server must not hold a thread */
#define MAX_REPLY (128 * 1024)

enum { RECORD_ALERT = 21, RECORD_HANDSHAKE = 22 };
enum { SERVER_HELLO = 2, CERTIFICATE = 11, SERVER_KEY = 12, SERVER_DONE = 14 };

/* Numbers from the IANA list of TLS cipher suites */
static const guint16 TLS13_CIPHERS[] = {0x1301, 0x1302, 0x1303};
/* Everything common, weak ones too: the question is only which version is spoken. */
static const guint16 COMMON_CIPHERS[] = {
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xCCAA, 0xC009, 0xC013,
    0xC00A, 0xC014, 0xC023, 0xC027, 0xC024, 0xC028, 0x0033, 0x0039, 0x0067, 0x006B, 0x009C,
    0x009D, 0x002F, 0x0035, 0x003C, 0x003D, 0xC008, 0xC012, 0x0016, 0x000A, 0xC007, 0xC011,
    0x0005, 0x0004};
static const guint16 RC4_CIPHERS[] = {0xC007, 0xC011, 0x0005, 0x0004};
static const guint16 TRIPLE_DES_CIPHERS[] = {0xC008, 0xC012, 0x0016, 0x0013, 0x000A};
static const guint16 DHE_CIPHERS[] = {0x009E, 0x009F, 0xCCAA, 0x0033, 0x0039,
                                      0x0067, 0x006B, 0x0016};
static const struct {
    guint16 cipher;
    const char *problem;
} BROKEN_CIPHERS[] = {
#define NO_ENCRYPTION "It accepts connections with no encryption at all"
#define NO_IDENTITY "It accepts connections that never prove whose server it is"
#define TINY_KEYS "It accepts encryption keys so short that they can be guessed"
    {0x0001, NO_ENCRYPTION}, {0x0002, NO_ENCRYPTION}, {0x003B, NO_ENCRYPTION},
    {0xC006, NO_ENCRYPTION}, {0xC010, NO_ENCRYPTION}, {0xC015, NO_ENCRYPTION},
    {0x0018, NO_IDENTITY},   {0x001B, NO_IDENTITY},   {0x0034, NO_IDENTITY},
    {0x003A, NO_IDENTITY},   {0x006C, NO_IDENTITY},   {0x006D, NO_IDENTITY},
    {0x00A6, NO_IDENTITY},   {0x00A7, NO_IDENTITY},   {0xC016, NO_IDENTITY},
    {0xC017, NO_IDENTITY},   {0xC018, NO_IDENTITY},   {0xC019, NO_IDENTITY},
    {0x0003, TINY_KEYS},     {0x0006, TINY_KEYS},     {0x0008, TINY_KEYS},
    {0x0009, TINY_KEYS},     {0x0011, TINY_KEYS},     {0x0012, TINY_KEYS},
    {0x0014, TINY_KEYS},     {0x0015, TINY_KEYS},     {0x0017, TINY_KEYS},
    {0x0019, TINY_KEYS},     {0x001A, TINY_KEYS},     {0x0062, TINY_KEYS},
    {0x0064, TINY_KEYS},
};

const char *tls_cipher_problem(guint16 cipher)
{
    for (gsize i = 0; i < G_N_ELEMENTS(BROKEN_CIPHERS); i++)
        if (BROKEN_CIPHERS[i].cipher == cipher)
            return BROKEN_CIPHERS[i].problem;
    return NULL;
}

static gboolean contains(const guint16 *list, gsize n, guint16 value)
{
    for (gsize i = 0; i < n; i++)
        if (list[i] == value)
            return TRUE;
    return FALSE;
}

/* ---- Writing ---- */

static void put8(GByteArray *out, guint value)
{
    guint8 byte = (guint8)value;
    g_byte_array_append(out, &byte, 1);
}

static void put16(GByteArray *out, guint value)
{
    put8(out, value >> 8);
    put8(out, value & 0xFF);
}

/* Leaves room for the size of what follows, which end_size() fills in. */
static guint begin_size(GByteArray *out, int bytes)
{
    for (int i = 0; i < bytes; i++)
        put8(out, 0);
    return out->len;
}

static void end_size(GByteArray *out, guint start, int bytes)
{
    guint size = out->len - start;
    for (int i = 1; i <= bytes; i++, size >>= 8)
        out->data[start - i] = size & 0xFF;
}

static void put_random(GByteArray *out, int n)
{
    while (n-- > 0)
        put8(out, g_random_int_range(0, 256));
}

static void put_list(GByteArray *out, guint extension, const guint16 *values, gsize n)
{
    put16(out, extension);
    put16(out, 2 * n + 2);
    put16(out, 2 * n);
    for (gsize i = 0; i < n; i++)
        put16(out, values[i]);
}

static guint16 offered_version(TlsOffer offer)
{
    switch (offer) {
    case OFFER_SSL3: return 0x0300;
    case OFFER_TLS10: return 0x0301;
    case OFFER_TLS11: return 0x0302;
    case OFFER_TLS13: return 0x0304;
    default: return 0x0303;
    }
}

static void put_ciphers(GByteArray *out, TlsOffer offer)
{
    const guint16 *list = COMMON_CIPHERS;
    gsize n = G_N_ELEMENTS(COMMON_CIPHERS);

    switch (offer) {
    case OFFER_TLS13: list = TLS13_CIPHERS; n = G_N_ELEMENTS(TLS13_CIPHERS); break;
    case OFFER_RC4: list = RC4_CIPHERS; n = G_N_ELEMENTS(RC4_CIPHERS); break;
    case OFFER_3DES: list = TRIPLE_DES_CIPHERS; n = G_N_ELEMENTS(TRIPLE_DES_CIPHERS); break;
    case OFFER_DHE: list = DHE_CIPHERS; n = G_N_ELEMENTS(DHE_CIPHERS); break;
    case OFFER_BROKEN:
        for (gsize i = 0; i < G_N_ELEMENTS(BROKEN_CIPHERS); i++)
            put16(out, BROKEN_CIPHERS[i].cipher);
        n = 0;
        break;
    default: break;
    }
    for (gsize i = 0; i < n; i++)
        put16(out, list[i]);
    if (offer != OFFER_TLS13)
        put16(out, 0x00FF); /* says that renegotiation is done safely */
}

static void put_extensions(GByteArray *out, TlsOffer offer, const char *host)
{
    static const guint16 groups[] = {0x001D, 0x0017, 0x0018, 0x0019};
    static const guint16 signatures[] = {0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805,
                                         0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201};
    if (host) {
        gsize n = strlen(host);
        put16(out, 0); /* server name */
        put16(out, n + 5);
        put16(out, n + 3);
        put8(out, 0);
        put16(out, n);
        g_byte_array_append(out, (const guint8 *)host, n);
    }
    put_list(out, 10, groups, G_N_ELEMENTS(groups));
    put16(out, 11); /* point formats: uncompressed */
    put16(out, 2);
    put16(out, 0x0100);
    if (offered_version(offer) >= 0x0303)
        put_list(out, 13, signatures, G_N_ELEMENTS(signatures));
    if (offer == OFFER_TLS13) {
        put16(out, 43); /* supported versions */
        put16(out, 3);
        put8(out, 2);
        put16(out, 0x0304);
        /* Any 32 bytes are a valid X25519 key. Nobody knows its secret half, which
         * is fine, because the connection ends before that is needed. */
        put16(out, 51);
        put16(out, 38);
        put16(out, 36);
        put16(out, 0x001D);
        put16(out, 32);
        put_random(out, 32);
    }
}

void tls_write_hello(GByteArray *out, TlsOffer offer, const char *host)
{
    guint16 version = offered_version(offer);

    put8(out, RECORD_HANDSHAKE);
    put16(out, MIN(version, 0x0301));
    guint record = begin_size(out, 2);
    put8(out, 1); /* ClientHello */
    guint message = begin_size(out, 3);
    put16(out, MIN(version, 0x0303)); /* TLS 1.3 says its version in an extension */
    put_random(out, 32);
    if (offer == OFFER_TLS13) {
        put8(out, 32); /* a session, as older equipment on the way expects one */
        put_random(out, 32);
    } else {
        put8(out, 0);
    }
    guint ciphers = begin_size(out, 2);
    put_ciphers(out, offer);
    end_size(out, ciphers, 2);
    put16(out, 0x0100); /* no compression */
    if (offer != OFFER_SSL3) {
        guint extensions = begin_size(out, 2);
        put_extensions(out, offer, host);
        end_size(out, extensions, 2);
    }
    end_size(out, message, 3);
    end_size(out, record, 2);
}

/* ---- Reading ---- */

static guint get16(const guint8 *p)
{
    return (guint)p[0] << 8 | p[1];
}

static guint get24(const guint8 *p)
{
    return (guint)p[0] << 16 | get16(p + 1);
}

static gboolean read_server_hello(const guint8 *p, gsize n, TlsReply *out)
{
    if (n < 35 || n < 35u + p[34] + 3)
        return FALSE;
    gsize at = 35 + p[34];
    out->version = get16(p);
    out->cipher = get16(p + at);
    at += 3;
    if (n - at < 2)
        return TRUE;
    at += 2;
    while (n - at >= 4) {
        guint type = get16(p + at), size = get16(p + at + 2);
        at += 4;
        if (n - at < size)
            return FALSE;
        if (type == 43 && size == 2)
            out->version = get16(p + at);
        at += size;
    }
    return TRUE;
}

static void read_chain(const guint8 *p, gsize n, TlsReply *out)
{
    if (n < 3)
        return;
    p += 3;
    n -= 3;
    while (n >= 3 && n - 3 >= get24(p) && out->chain->len < 10) {
        gsize size = get24(p);
        g_ptr_array_add(out->chain, g_bytes_new(p + 3, size));
        p += 3 + size;
        n -= 3 + size;
    }
}

static unsigned read_dh_bits(const guint8 *p, gsize n)
{
    if (n < 2 || n - 2 < get16(p))
        return 0;
    n = get16(p);
    p += 2;
    while (n > 0 && *p == 0) {
        p++;
        n--;
    }
    return n > 0 ? n * 8 - (7 - g_bit_nth_msf(*p, -1)) : 0;
}

/* Joins the handshake records up to the first other one. */
static GByteArray *join_records(const guint8 *data, gsize length, gboolean *ended)
{
    GByteArray *joined = g_byte_array_new();
    *ended = FALSE;
    while (length >= 5) {
        gsize size = get16(data + 3);
        if (data[0] != RECORD_HANDSHAKE || data[1] != 3) {
            *ended = TRUE; /* a refusal, encrypted from here on, or not TLS */
            break;
        }
        if (length - 5 < size)
            break;
        g_byte_array_append(joined, data + 5, size);
        data += 5 + size;
        length -= 5 + size;
    }
    if (length > 0 && data[0] != RECORD_HANDSHAKE)
        *ended = TRUE;
    return joined;
}

static gboolean fits(const TlsReply *reply, TlsOffer offer)
{
    switch (offer) {
    case OFFER_RC4:
        return contains(RC4_CIPHERS, G_N_ELEMENTS(RC4_CIPHERS), reply->cipher);
    case OFFER_3DES:
        return contains(TRIPLE_DES_CIPHERS, G_N_ELEMENTS(TRIPLE_DES_CIPHERS), reply->cipher);
    case OFFER_DHE:
        return contains(DHE_CIPHERS, G_N_ELEMENTS(DHE_CIPHERS), reply->cipher);
    case OFFER_BROKEN:
        return tls_cipher_problem(reply->cipher) != NULL;
    default:
        return reply->version == offered_version(offer); /* servers may pick an older one */
    }
}

gboolean tls_read_reply(const guint8 *data, gsize length, TlsOffer offer, TlsReply *out)
{
    gboolean ended, greeted = FALSE, done = FALSE;
    GByteArray *joined = join_records(data, length, &ended);
    const guint8 *p = joined->data;
    gsize left = joined->len;

    tls_reply_clear(out);
    out->chain = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    while (!done && left >= 4 && left - 4 >= get24(p + 1)) {
        const guint8 *body = p + 4;
        gsize size = get24(p + 1);
        if (!greeted) {
            greeted = p[0] == SERVER_HELLO && read_server_hello(body, size, out);
            /* TLS 1.3 encrypts everything after this. */
            done = !greeted || out->version >= 0x0304;
        } else if (p[0] == CERTIFICATE) {
            read_chain(body, size, out);
        } else if (p[0] == SERVER_KEY && offer == OFFER_DHE) {
            out->dh_bits = read_dh_bits(body, size);
        } else if (p[0] == SERVER_DONE) {
            done = TRUE;
        }
        p = body + size;
        left -= 4 + size;
    }
    g_byte_array_unref(joined);
    if (greeted)
        out->answer = fits(out, offer) ? ANSWER_YES : ANSWER_NO;
    else if (done || ended)
        out->answer = ANSWER_NO;
    return done || ended;
}

void tls_reply_clear(TlsReply *reply)
{
    g_clear_pointer(&reply->chain, g_ptr_array_unref);
    memset(reply, 0, sizeof *reply);
}

/* ---- Asking ---- */

void tls_probe(GSocketAddress *address, const char *host, TlsOffer offer, GCancellable *cancel,
               TlsReply *out)
{
    memset(out, 0, sizeof *out);
    GSocketClient *client = g_socket_client_new();
    g_socket_client_set_enable_proxy(client, FALSE);
    g_socket_client_set_timeout(client, WAIT_S);
    GSocketConnection *link =
        g_socket_client_connect(client, G_SOCKET_CONNECTABLE(address), cancel, NULL);
    g_object_unref(client);
    if (!link)
        return;

    GByteArray *hello = g_byte_array_new(), *reply = g_byte_array_new();
    GError *error = NULL;
    gint64 deadline = g_get_monotonic_time() + TOTAL_WAIT_US;
    gboolean done = FALSE;
    guint8 chunk[8192];
    gssize n = 0;
    tls_write_hello(hello, offer, host);
    if (g_output_stream_write_all(g_io_stream_get_output_stream(G_IO_STREAM(link)), hello->data,
                                  hello->len, NULL, cancel, &error)) {
        GInputStream *in = g_io_stream_get_input_stream(G_IO_STREAM(link));
        while (!done && reply->len < MAX_REPLY && g_get_monotonic_time() < deadline &&
               (n = g_input_stream_read(in, chunk, sizeof chunk, cancel, &error)) > 0) {
            g_byte_array_append(reply, chunk, n);
            done = tls_read_reply(reply->data, reply->len, offer, out);
        }
    }
    /* Many servers just hang up when they are offered nothing they accept. */
    if (reply->len == 0 && ((n == 0 && !error) ||
                            g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CONNECTION_CLOSED)))
        out->answer = ANSWER_NO;
    g_clear_error(&error);
    g_byte_array_unref(hello);
    g_byte_array_unref(reply);
    g_io_stream_close(G_IO_STREAM(link), NULL, NULL);
    g_object_unref(link);
}
