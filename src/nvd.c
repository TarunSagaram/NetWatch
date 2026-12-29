#include "nvd.h"

#include <glib/gstdio.h>
#include <string.h>

#define NVD_HOST "services.nvd.nist.gov"
#define KEEP_SECONDS (24 * 60 * 60)
#define MAX_REPLY (32 * 1024 * 1024)

/* Without a key, the NVD allows 5 requests in any 30 seconds. */
#define WINDOW_REQUESTS 5
#define WINDOW_US (31 * G_USEC_PER_SEC)

static gboolean wait_for_turn(GCancellable *cancel, GError **error)
{
    static gint64 sent[WINDOW_REQUESTS]; /* the oldest is at next */
    static int next;

    gint64 wait = sent[next] ? sent[next] + WINDOW_US - g_get_monotonic_time() : 0;
    if (wait > 0) {
        GPollFD fd;
        if (g_cancellable_make_pollfd(cancel, &fd)) {
            g_poll(&fd, 1, wait / 1000 + 1);
            g_cancellable_release_fd(cancel);
        } else {
            g_usleep(wait);
        }
    }
    if (g_cancellable_set_error_if_cancelled(cancel, error))
        return FALSE;
    sent[next] = g_get_monotonic_time();
    next = (next + 1) % WINDOW_REQUESTS;
    return TRUE;
}

/* Returns everything the server sends in reply to one HTTPS request. */
static GByteArray *exchange(const char *path, GCancellable *cancel, GError **error)
{
    GSocketClient *client = g_socket_client_new();
    g_socket_client_set_tls(client, TRUE); /* checks the certificate */
    g_socket_client_set_timeout(client, 30);
    GSocketConnection *link =
        g_socket_client_connect_to_host(client, NVD_HOST, 443, cancel, error);
    g_object_unref(client);
    if (!link)
        return NULL;

    /* HTTP 1.0, so that the reply comes in one piece and then ends. */
    char *request = g_strdup_printf("GET %s HTTP/1.0\r\nHost: " NVD_HOST "\r\n"
                                    "User-Agent: NetWatch\r\nAccept: application/json\r\n"
                                    "Connection: close\r\n\r\n", path);
    GByteArray *reply = g_byte_array_new();
    guint8 *chunk = g_malloc(65536);
    gssize n = -1;
    if (g_output_stream_write_all(g_io_stream_get_output_stream(G_IO_STREAM(link)), request,
                                  strlen(request), NULL, cancel, error)) {
        GInputStream *in = g_io_stream_get_input_stream(G_IO_STREAM(link));
        while ((n = g_input_stream_read(in, chunk, 65536, cancel, error)) > 0) {
            g_byte_array_append(reply, chunk, n);
            if (reply->len > MAX_REPLY) {
                g_set_error(error, G_IO_ERROR, G_IO_ERROR_MESSAGE_TOO_LARGE,
                            "The NVD sent too much data");
                n = -1;
                break;
            }
        }
    }
    g_free(chunk);
    g_free(request);
    g_io_stream_close(G_IO_STREAM(link), NULL, NULL);
    g_object_unref(link);
    if (n < 0) {
        g_byte_array_unref(reply);
        return NULL;
    }
    g_byte_array_append(reply, (const guint8 *)"", 1); /* ends the headers as a string */
    return reply;
}

/* Returns the body of a successful reply. */
static char *fetch(const char *path, gsize *len, GCancellable *cancel, GError **error)
{
    if (!wait_for_turn(cancel, error))
        return NULL;
    GByteArray *reply = exchange(path, cancel, error);
    if (!reply)
        return NULL;

    char *text = (char *)reply->data, *body = strstr(text, "\r\n\r\n");
    int status = 0;
    if (g_str_has_prefix(text, "HTTP/1.") && strchr(text, ' '))
        status = atoi(strchr(text, ' ') + 1);
    if (body && status == 200) {
        body += 4;
        *len = reply->len - 1 - (body - text);
        body = g_memdup2(body, *len + 1);
    } else {
        body = NULL;
        if (status == 403 || status == 429 || status == 503)
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_BUSY,
                        "The NVD is busy. Scan again in a minute.");
        else
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_FAILED,
                        "The NVD gave an unexpected answer (%d).", status);
    }
    g_byte_array_unref(reply);
    return body;
}

static char *cache_path(const char *cpe)
{
    char *name = g_strdup_printf("%s.json", cpe);
    g_strcanon(name, G_CSET_A_2_Z G_CSET_a_2_z G_CSET_DIGITS "._-", '_');
    char *path = g_build_filename(g_get_user_cache_dir(), "netwatch", "nvd", name, NULL);
    g_free(name);
    return path;
}

static gboolean add_cached(FlawList *list, const char *path, const char *product,
                           const char *label)
{
    GStatBuf info;
    char *text;
    gsize len;
    gint64 now = g_get_real_time() / G_USEC_PER_SEC;

    if (g_stat(path, &info) != 0 || info.st_mtime > now ||
        now - info.st_mtime > KEEP_SECONDS || !g_file_get_contents(path, &text, &len, NULL))
        return FALSE;
    gboolean ok = flaws_add_reply(list, text, len, product, label);
    g_free(text);
    return ok;
}

static gboolean add_product_flaws(FlawList *list, const char *cpe, const char *product,
                                  const char *label, GCancellable *cancel, GError **error)
{
    char *path = cache_path(cpe);
    gboolean ok = add_cached(list, path, product, label);
    if (!ok) {
        gsize len = 0;
        char *url = g_strdup_printf("/rest/json/cves/2.0?cpeName=%s&isVulnerable&noRejected",
                                    cpe);
        char *body = fetch(url, &len, cancel, error);
        g_free(url);
        ok = body && flaws_add_reply(list, body, len, product, label);
        if (ok) {
            char *folder = g_path_get_dirname(path);
            g_mkdir_with_parents(folder, 0700);
            g_file_set_contents(path, body, len, NULL); /* only saves time, so may fail */
            g_free(folder);
        } else if (body) {
            g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                        "The NVD's answer was incomplete.");
        }
        g_free(body);
    }
    g_free(path);
    return ok;
}

gboolean nvd_add_flaws(FlawList *list, const Software *software, GCancellable *cancel,
                       GError **error)
{
    char cpe[160], label[72];
    software_describe(software, label, sizeof label);
    for (int i = 0; i < 2; i++)
        if (software_cpe(software, i, cpe, sizeof cpe) &&
            !add_product_flaws(list, cpe, software->products[i], label, cancel, error))
            return FALSE;
    return TRUE;
}
