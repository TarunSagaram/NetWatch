#include "site_check.h"

#include <string.h>

#define WAIT_S 10
#define PROBES_AT_ONCE 3 /* some servers turn away more */
#define LAST_PROBE_US (12 * G_USEC_PER_SEC) /* later ones are left unanswered */
#define DAY 86400
#define EXPIRES_SOON (14 * DAY)

/* ---- What to check ---- */

gboolean site_check_parse(const char *text, char **host, guint16 *port, GError **error)
{
    char *site = g_strstrip(g_strdup(text));
    const char *start = strstr(site, "://");
    guint16 usual = 443;

    start = start ? start + 3 : site;
    char *place = g_strndup(start, strcspn(start, "/?#"));
    GSocketConnectable *parsed =
        *place ? g_network_address_parse(place, usual, NULL) : NULL;
    *host = NULL;
    if (parsed) {
        const char *name = g_network_address_get_hostname(G_NETWORK_ADDRESS(parsed));
        *port = g_network_address_get_port(G_NETWORK_ADDRESS(parsed));
        /* A name with other letters travels in an ASCII form. */
        *host = g_hostname_is_ip_address(name) ? g_strdup(name) : g_hostname_to_ascii(name);
        g_object_unref(parsed);
    }
    gboolean ok = *host && **host && *port != 0 && strlen(*host) <= 253 &&
                  !strpbrk(*host, " @\t\"'<>\\");
    if (!ok) {
        g_clear_pointer(host, g_free);
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                    "Enter a website such as example.com.");
    }
    g_free(place);
    g_free(site);
    return ok;
}

/* ---- The certificate ---- */

static gboolean accept_any(GTlsConnection *c, GTlsCertificate *cert, GTlsCertificateFlags flags,
                           gpointer data)
{
    (void)c, (void)cert, (void)flags, (void)data;
    return TRUE; /* bad certificates are what this looks for; nothing private is sent */
}

/* Connects like a browser would, and returns the certificates it was shown. */
static GPtrArray *fetch_chain(GSocketConnection *link, GSocketConnectable *site,
                              GCancellable *cancel)
{
    GPtrArray *chain = g_ptr_array_new_with_free_func((GDestroyNotify)g_bytes_unref);
    GIOStream *secure = g_tls_client_connection_new(G_IO_STREAM(link), site, NULL);
    if (!secure)
        return chain;
    g_signal_connect(secure, "accept-certificate", G_CALLBACK(accept_any), NULL);
    /* Some servers show theirs and then refuse, because they want one from us. */
    g_tls_connection_handshake(G_TLS_CONNECTION(secure), cancel, NULL);
    GTlsCertificate *cert = g_tls_connection_get_peer_certificate(G_TLS_CONNECTION(secure));
    for (; cert && chain->len < 10; cert = g_tls_certificate_get_issuer(cert)) {
        GByteArray *der = NULL;
        g_object_get(cert, "certificate", &der, NULL);
        if (der)
            g_ptr_array_add(chain, g_byte_array_free_to_bytes(der));
    }
    g_object_unref(secure);
    return chain;
}

/* Asks the system's list of authorities. */
static GTlsCertificateFlags verify(const GPtrArray *chain, GSocketConnectable *site,
                                   GCancellable *cancel)
{
    GTlsBackend *backend = g_tls_backend_get_default();
    GTlsDatabase *known = g_tls_backend_get_default_database(backend);
    GTlsCertificate *cert = NULL;
    GTlsCertificateFlags flags = G_TLS_CERTIFICATE_GENERIC_ERROR;

    for (guint i = chain->len; i > 0; i--) { /* each one needs its issuer first */
        GBytes *bytes = g_ptr_array_index(chain, i - 1);
        GByteArray *der = g_byte_array_new();
        g_byte_array_append(der, g_bytes_get_data(bytes, NULL), g_bytes_get_size(bytes));
        GTlsCertificate *one =
            g_initable_new(g_tls_backend_get_certificate_type(backend), NULL, NULL,
                           "certificate", der, "issuer", cert, NULL);
        g_byte_array_unref(der);
        g_clear_object(&cert);
        cert = one;
    }
    if (cert && known)
        flags = g_tls_database_verify_chain(known, cert, G_TLS_DATABASE_PURPOSE_AUTHENTICATE_SERVER,
                                            site, NULL, G_TLS_DATABASE_VERIFY_NONE, cancel, NULL);
    g_clear_object(&cert);
    g_clear_object(&known);
    return flags;
}

static void use_chain(SiteReport *report, const GPtrArray *chain, GSocketConnectable *site,
                      GCancellable *cancel)
{
    gsize size;
    if (chain->len == 0)
        return;
    const guint8 *der = g_bytes_get_data(g_ptr_array_index(chain, 0), &size);
    report->has_certificate = certificate_read(der, size, &report->certificate);
    report->trust = verify(chain, site, cancel);
    for (guint i = 1; i < chain->len && !report->weak_signer; i++) {
        Certificate signer;
        der = g_bytes_get_data(g_ptr_array_index(chain, i), &size);
        /* Nobody relies on the signature that a root puts on itself. */
        if (certificate_read(der, size, &signer) && !signer.self_issued &&
            (signer.weak_signature || signer.weak_key))
            report->weak_signer = g_strdup(signer.subject);
    }
}

/* ---- The encryption ---- */

typedef struct {
    GSocketAddress *address;
    const char *name; /* NULL if the site is a bare address */
    TlsOffer offer;
    GCancellable *cancel;
    gint64 latest_start;
    TlsReply reply;
} Probe;

static void run_probe(gpointer data, gpointer unused)
{
    (void)unused;
    Probe *probe = data;
    if (g_get_monotonic_time() < probe->latest_start)
        tls_probe(probe->address, probe->name, probe->offer, probe->cancel, &probe->reply);
}

/* Makes every offer that has no answer yet, and returns how many still have none. */
static int run_probes(Probe probes[TLS_OFFERS])
{
    int unanswered = 0;
    GThreadPool *pool = g_thread_pool_new(run_probe, NULL, PROBES_AT_ONCE, FALSE, NULL);
    for (int i = 0; i < TLS_OFFERS; i++)
        if (probes[i].reply.answer == ANSWER_UNKNOWN) {
            tls_reply_clear(&probes[i].reply);
            g_thread_pool_push(pool, &probes[i], NULL);
        }
    g_thread_pool_free(pool, FALSE, TRUE); /* waits for all of them */
    for (int i = 0; i < TLS_OFFERS; i++)
        unanswered += probes[i].reply.answer == ANSWER_UNKNOWN;
    return unanswered;
}

SiteReport *site_check_run(const char *host, guint16 port, GCancellable *cancel, GError **error)
{
    GSocketConnectable *site = g_network_address_new(host, port);
    GSocketClient *client = g_socket_client_new();
    g_socket_client_set_enable_proxy(client, FALSE);
    g_socket_client_set_timeout(client, WAIT_S);
    GSocketConnection *link = g_socket_client_connect(client, site, cancel, error);
    g_object_unref(client);
    GSocketAddress *address = link ? g_socket_connection_get_remote_address(link, error) : NULL;
    if (!address) {
        if (error && g_error_matches(*error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT)) {
            g_clear_error(error);
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                        "%s did not answer. It may be busy or offline, so try again later.", host);
        }
        g_clear_object(&link);
        g_object_unref(site);
        return NULL;
    }

    SiteReport *report = g_new0(SiteReport, 1);
    report->host = g_strdup(host);
    report->port = port;
    report->address = g_inet_address_to_string(
        g_inet_socket_address_get_address(G_INET_SOCKET_ADDRESS(address)));
    report->checked = g_get_real_time() / G_USEC_PER_SEC;

    GPtrArray *chain = fetch_chain(link, site, cancel);
    g_object_unref(link);
    Probe probes[TLS_OFFERS];
    gint64 latest_start = g_get_monotonic_time() + LAST_PROBE_US;
    for (int i = 0; i < TLS_OFFERS; i++)
        probes[i] = (Probe){.address = address, .offer = i, .cancel = cancel,
                            .latest_start = latest_start,
                            .name = g_hostname_is_ip_address(host) ? NULL : host};
    int unanswered = run_probes(probes);
    if (unanswered > 0 && unanswered < TLS_OFFERS)
        run_probes(probes); /* a busy server drops some connections */
    gboolean secure = chain->len > 0;
    for (int i = 0; i < TLS_OFFERS; i++) {
        TlsReply *reply = &probes[i].reply;
        report->offers[i] = reply->answer;
        secure |= reply->answer == ANSWER_YES;
        if (i == OFFER_BROKEN && reply->answer == ANSWER_YES)
            report->broken_cipher = reply->cipher;
        if (i == OFFER_DHE)
            report->dh_bits = reply->dh_bits;
    }
    /* Libraries refuse to talk to the oldest servers, but the probes do. */
    for (int i = TLS_OFFERS - 1; i >= 0; i--) {
        if (chain->len == 0 && probes[i].reply.chain && probes[i].reply.chain->len > 0) {
            g_ptr_array_unref(chain);
            chain = g_ptr_array_ref(probes[i].reply.chain);
        }
        tls_reply_clear(&probes[i].reply);
    }
    use_chain(report, chain, site, cancel);

    g_ptr_array_unref(chain);
    g_object_unref(address);
    g_object_unref(site);
    if (!secure || g_cancellable_is_cancelled(cancel)) {
        if (!g_cancellable_set_error_if_cancelled(cancel, error))
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                        "%s answers on port %u, but not with HTTPS.", host, port);
        g_clear_pointer(&report, site_report_free);
    }
    return report;
}

void site_report_free(SiteReport *report)
{
    if (!report)
        return;
    g_free(report->host);
    g_free(report->address);
    g_free(report->weak_signer);
    g_free(report);
}

/* ---- What it means ---- */

typedef struct {
    Finding *items;
    int count;
} Findings;

static void add(Findings *list, FindingLevel level, const char *title, const char *detail, ...)
    G_GNUC_PRINTF(4, 5);

static void add(Findings *list, FindingLevel level, const char *title, const char *detail, ...)
{
    if (list->count == MAX_FINDINGS)
        return;
    Finding *f = &list->items[list->count++];
    va_list args;
    f->level = level;
    g_strlcpy(f->title, title, sizeof f->title);
    va_start(args, detail);
    g_vsnprintf(f->detail, sizeof f->detail, detail, args);
    va_end(args);
}

static void judge_dates(const SiteReport *r, Findings *list)
{
    const Certificate *c = &r->certificate;
    gint64 left = c->not_after - r->checked, life = c->not_after - c->not_before;
    long days = (long)(ABS(left) / DAY);
    const char *s = days == 1 ? "" : "s";

    if (left < 0) {
        char ago[48] = "less than a day";
        if (days >= 730)
            g_snprintf(ago, sizeof ago, "more than %ld years", days / 366);
        else if (days > 0)
            g_snprintf(ago, sizeof ago, "%ld day%s", days, s);
        add(list, FINDING_BAD, "The certificate has expired",
            "It ran out %s ago. Browsers warn visitors away until it is renewed.", ago);
    } else if (r->checked < c->not_before) {
        add(list, FINDING_BAD, "The certificate is not valid yet",
            "Its start date is in the future. If that looks wrong, check this computer's clock.");
    } else if (left < EXPIRES_SOON && left < life / 4) { /* some only ever last a week */
        add(list, FINDING_WARNING, "The certificate expires soon",
            "%ld day%s left. It should have been renewed by now.", days, s);
    } else {
        add(list, FINDING_GOOD, "The certificate is in date", "%ld day%s left.", days, s);
    }
}

static void judge_trust(const SiteReport *r, Findings *list)
{
    const Certificate *c = &r->certificate;

    if (r->trust & G_TLS_CERTIFICATE_BAD_IDENTITY)
        add(list, FINDING_BAD, "The certificate is for another site",
            "It does not cover %s, so there is no proof that this is the right server.", r->host);
    if (r->trust & G_TLS_CERTIFICATE_REVOKED)
        add(list, FINDING_BAD, "The certificate was withdrawn",
            "The authority that issued it says not to trust it any more.");
    if (r->trust & G_TLS_CERTIFICATE_UNKNOWN_CA) {
        if (c->self_issued)
            add(list, FINDING_BAD, "The certificate is self-signed",
                "The server vouches for itself. That is common on home devices, but on a public "
                "website anyone could have made it.");
        else
            add(list, FINDING_BAD, "No trusted authority vouches for it",
                "Its issuer is not one that this computer trusts, or the server leaves out a "
                "certificate that leads to one.");
    } else if (r->trust & G_TLS_CERTIFICATE_GENERIC_ERROR) {
        add(list, FINDING_WARNING, "The certificate could not be verified",
            "This computer could not work out whether to trust it.");
    }
    if (!(r->trust & ~(G_TLS_CERTIFICATE_EXPIRED | G_TLS_CERTIFICATE_NOT_ACTIVATED |
                       G_TLS_CERTIFICATE_INSECURE)))
        add(list, FINDING_GOOD, "The right site, vouched for",
            "It covers %s and comes from an authority that this computer trusts.", r->host);
}

static void judge_strength(const SiteReport *r, Findings *list)
{
    const Certificate *c = &r->certificate;
    int before = list->count;

    if (c->weak_key)
        add(list, FINDING_BAD, "The certificate's key is too short",
            "%s can be broken with enough computing power. 2048 bits is the minimum.", c->key);
    if (c->weak_signature && !c->self_issued)
        add(list, FINDING_BAD, "The certificate's signature is weak",
            "It uses %s, which can be forged.", c->signature);
    if (r->weak_signer)
        add(list, FINDING_BAD, "A certificate behind it is weak",
            "The one for \"%s\" uses a signature or key that can be forged.", r->weak_signer);
    if (list->count == before && (r->trust & G_TLS_CERTIFICATE_INSECURE))
        add(list, FINDING_BAD, "The certificate uses weak cryptography",
            "This computer considers its signature or key unsafe.");
}

static void judge_versions(const SiteReport *r, Findings *list)
{
    const TlsAnswer *a = r->offers;
    gboolean tls10 = a[OFFER_TLS10] == ANSWER_YES, tls11 = a[OFFER_TLS11] == ANSWER_YES;

    if (a[OFFER_SSL3] == ANSWER_YES)
        add(list, FINDING_BAD, "It still accepts SSL 3.0",
            "This version from 1996 is broken: an attacker in between can read parts of the "
            "traffic.");
    if (tls10 || tls11)
        add(list, FINDING_WARNING, "It still accepts outdated TLS",
            "%s %s retired in 2021. Browsers no longer use %s.",
            tls10 && tls11 ? "TLS 1.0 and 1.1" : tls10 ? "TLS 1.0" : "TLS 1.1",
            tls10 && tls11 ? "were" : "was", tls10 && tls11 ? "them" : "it");
    if (a[OFFER_TLS13] == ANSWER_YES)
        add(list, FINDING_GOOD, "It offers TLS 1.3", "That is the newest and safest version.");
    else if (a[OFFER_TLS12] == ANSWER_YES && a[OFFER_TLS13] == ANSWER_NO)
        add(list, FINDING_NOTE, "It does not offer TLS 1.3",
            "TLS 1.2 is still safe when set up well, but 1.3 is safer and faster.");
    else if (a[OFFER_TLS12] == ANSWER_NO && a[OFFER_TLS13] == ANSWER_NO)
        add(list, FINDING_BAD, "It offers no modern encryption",
            "Neither TLS 1.2 nor 1.3 works, so current browsers refuse to connect.");
}

static void judge_ciphers(const SiteReport *r, Findings *list)
{
    const TlsAnswer *a = r->offers;
    int before = list->count;

    if (a[OFFER_BROKEN] == ANSWER_YES)
        add(list, FINDING_BAD, "It accepts broken encryption", "%s.",
            tls_cipher_problem(r->broken_cipher));
    if (a[OFFER_RC4] == ANSWER_YES)
        add(list, FINDING_BAD, "It accepts RC4",
            "This old cipher leaks parts of what it encrypts, and has been banned since 2015.");
    if (a[OFFER_3DES] == ANSWER_YES)
        add(list, FINDING_WARNING, "It accepts Triple DES",
            "This cipher from the 1990s leaks data on long connections.");
    if (r->dh_bits > 0 && r->dh_bits < 2048)
        add(list, r->dh_bits <= 1024 ? FINDING_BAD : FINDING_WARNING, "Its key exchange is weak",
            "It uses %u-bit Diffie-Hellman numbers. 2048 bits is the minimum.", r->dh_bits);
    if (list->count == before && a[OFFER_BROKEN] == ANSWER_NO && a[OFFER_RC4] == ANSWER_NO &&
        a[OFFER_3DES] == ANSWER_NO)
        add(list, FINDING_GOOD, "It refuses weak encryption",
            "RC4, Triple DES and ciphers without real protection were all turned down.");
}

/* Keeps findings of the same level in the order they were added. */
static void sort_findings(Findings *list)
{
    for (int i = 1; i < list->count; i++) {
        Finding moved = list->items[i];
        int at = i;
        for (; at > 0 && list->items[at - 1].level > moved.level; at--)
            list->items[at] = list->items[at - 1];
        list->items[at] = moved;
    }
}

int site_report_judge(const SiteReport *r, Finding findings[MAX_FINDINGS])
{
    Findings list = {findings, 0};
    int unknown = 0;

    if (r->has_certificate) {
        judge_trust(r, &list);
        judge_dates(r, &list);
        judge_strength(r, &list);
    } else {
        add(&list, FINDING_BAD, "It shows no readable certificate",
            "Nothing proves whose server this is.");
    }
    judge_versions(r, &list);
    judge_ciphers(r, &list);
    for (int i = 0; i < TLS_OFFERS; i++)
        unknown += r->offers[i] == ANSWER_UNKNOWN;
    if (unknown > 0)
        add(&list, FINDING_NOTE, "Some checks got no answer",
            "%d of %d encryption checks timed out or were cut off, so weak settings could be "
            "missing from this list. Try again in a minute.", unknown, TLS_OFFERS);
    sort_findings(&list);
    return list.count;
}
