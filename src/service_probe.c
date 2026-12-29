#include "service_probe.h"

#include <netinet/in.h>
#include <string.h>

/* Seconds. Many programs speak first; the others get a question after this. */
#define GREETING_WAIT 1
#define ANSWER_WAIT 3
/* A server that sends one byte at a time must not hold a thread. */
#define TOTAL_WAIT_US (6 * G_USEC_PER_SEC)

typedef struct {
    const ScanTarget *target;
    guint16 port;
    const char *host;
    GCancellable *cancel;
} Probe;

typedef struct {
    GSocketConnection *tcp;
    GIOStream *stream; /* tcp, or TLS on top of it */
} Link;

typedef struct {
    char data[4096];
    gsize len;
} Answer;

static gboolean accept_any(GTlsConnection *c, GTlsCertificate *cert, GTlsCertificateFlags f,
                           gpointer data)
{
    (void)c, (void)cert, (void)f, (void)data;
    return TRUE; /* only the program's name is wanted, so no secret is at risk */
}

static void link_close(Link *link)
{
    if (link->stream)
        g_io_stream_close(link->stream, NULL, NULL);
    g_clear_object(&link->stream);
    g_clear_object(&link->tcp);
}

static gboolean link_open(Link *link, const Probe *probe, gboolean tls)
{
    struct sockaddr_storage native = probe->target->addr;
    if (native.ss_family == AF_INET)
        ((struct sockaddr_in *)&native)->sin_port = htons(probe->port);
    else
        ((struct sockaddr_in6 *)&native)->sin6_port = htons(probe->port);
    GSocketAddress *address =
        g_socket_address_new_from_native(&native, probe->target->addr_len);

    GSocketClient *client = g_socket_client_new();
    g_socket_client_set_enable_proxy(client, FALSE);
    g_socket_client_set_timeout(client, ANSWER_WAIT);
    link->stream = NULL;
    link->tcp = g_socket_client_connect(client, G_SOCKET_CONNECTABLE(address), probe->cancel,
                                        NULL);
    g_object_unref(client);
    g_object_unref(address);
    if (!link->tcp)
        return FALSE;
    if (!tls) {
        link->stream = g_object_ref(G_IO_STREAM(link->tcp));
        return TRUE;
    }

    GSocketConnectable *name = g_hostname_is_ip_address(probe->host)
        ? NULL : g_network_address_new(probe->host, probe->port);
    GIOStream *secure = g_tls_client_connection_new(G_IO_STREAM(link->tcp), name, NULL);
    g_clear_object(&name);
    if (secure) {
        g_signal_connect(secure, "accept-certificate", G_CALLBACK(accept_any), NULL);
        if (g_tls_connection_handshake(G_TLS_CONNECTION(secure), probe->cancel, NULL)) {
            link->stream = secure;
            return TRUE;
        }
        g_object_unref(secure);
    }
    link_close(link);
    return FALSE;
}

/* Reads until the end of a line, or of the headers of an HTTP reply. */
static void link_read(Link *link, const Probe *probe, int wait_s, Answer *answer)
{
    GInputStream *in = g_io_stream_get_input_stream(link->stream);
    gint64 deadline = g_get_monotonic_time() + TOTAL_WAIT_US;

    answer->len = 0;
    g_socket_set_timeout(g_socket_connection_get_socket(link->tcp), wait_s);
    while (answer->len < sizeof answer->data - 1 && g_get_monotonic_time() < deadline) {
        gssize n = g_input_stream_read(in, answer->data + answer->len,
                                       sizeof answer->data - 1 - answer->len, probe->cancel,
                                       NULL);
        if (n <= 0)
            break;
        answer->len += n;
        answer->data[answer->len] = '\0';
        if (g_str_has_prefix(answer->data, "HTTP/")) {
            if (strstr(answer->data, "\r\n\r\n"))
                break;
        } else if (answer->data[0] == '$') { /* Redis: the version is near the top */
            if (strstr(answer->data, "redis_version:") && answer->len > 200)
                break;
        } else if (strchr("HT$", answer->data[0]) == NULL ||
                   memchr(answer->data, '\n', answer->len)) {
            break;
        }
    }
    answer->data[answer->len] = '\0';
}

static gboolean link_send(Link *link, const Probe *probe, const char *text, gsize len)
{
    return g_output_stream_write_all(g_io_stream_get_output_stream(link->stream), text, len,
                                     NULL, probe->cancel, NULL);
}

/* Waits for a greeting, and sends a web request if there is none. */
static ServiceNext talk(const Probe *probe, gboolean tls, Service *service)
{
    Link link;
    Answer answer;

    memset(service, 0, sizeof *service);
    if (!link_open(&link, probe, tls))
        return SERVICE_UNKNOWN;
    link_read(&link, probe, GREETING_WAIT, &answer);
    if (answer.len == 0) {
        gboolean ipv6 = strchr(probe->host, ':') != NULL;
        char *request = g_strdup_printf("GET / HTTP/1.0\r\nHost: %s%s%s\r\n"
                                        "User-Agent: NetWatch\r\n\r\n",
                                        ipv6 ? "[" : "", probe->host, ipv6 ? "]" : "");
        if (link_send(&link, probe, request, strlen(request)))
            link_read(&link, probe, ANSWER_WAIT, &answer);
        g_free(request);
    }
    link_close(&link);
    ServiceNext next = service_identify(service, answer.data, answer.len);
    service->tls = tls;
    return next;
}

/* Sends one question on a new connection and keeps the answer if it helps. */
static void ask(const Probe *probe, const char *question, gsize len, Service *service)
{
    Link link;
    Answer answer;
    Service better;

    if (!link_open(&link, probe, FALSE))
        return;
    if (link_send(&link, probe, question, len))
        link_read(&link, probe, ANSWER_WAIT, &answer);
    else
        answer.len = 0;
    link_close(&link);
    if (service_identify(&better, answer.data, answer.len) == SERVICE_KNOWN)
        *service = better;
}

/* PostgreSQL never shows its version, but does say whether it has TLS. */
static gboolean is_postgres(const Probe *probe)
{
    static const char QUESTION[] = { 0, 0, 0, 8, 4, (char)210, 22, 47 };
    Link link;
    Answer answer;

    if (!link_open(&link, probe, FALSE))
        return FALSE;
    answer.len = 0;
    if (link_send(&link, probe, QUESTION, sizeof QUESTION))
        link_read(&link, probe, ANSWER_WAIT, &answer);
    link_close(&link);
    return answer.len == 1 && (answer.data[0] == 'S' || answer.data[0] == 'N');
}

void service_probe(const ScanTarget *target, guint16 port, const char *host,
                   GCancellable *cancel, Service *service)
{
    const Probe probe = { target, port, host, cancel };

    switch (talk(&probe, FALSE, service)) {
    case SERVICE_KNOWN:
        return;
    case SERVICE_ASK_REDIS:
        ask(&probe, "INFO server\r\n", 13, service);
        return;
    case SERVICE_ASK_MEMCACHED:
        ask(&probe, "version\r\n", 9, service);
        return;
    case SERVICE_UNKNOWN:
        if (is_postgres(&probe)) {
            g_strlcpy(service->protocol, "PostgreSQL", sizeof service->protocol);
            return;
        }
        break;
    case SERVICE_WANTS_TLS:
        break;
    }
    if (g_cancellable_is_cancelled(cancel))
        return;
    talk(&probe, TRUE, service);
    /* The handshake worked, but what is inside stays unknown. */
}
