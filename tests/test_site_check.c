/* Tests of the website check: reading replies, wording the findings, and checks of real
 * servers on this machine. The servers need the openssl command; without it, that part
 * is skipped. */
#include <glib/gstdio.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include "../src/site_check.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

/* ---- Reading what the user typed ---- */

static void check_parse(const char *text, const char *host, guint16 port)
{
    char *found = NULL;
    guint16 found_port = 0;
    gboolean ok = site_check_parse(text, &found, &found_port, NULL);
    if (ok != (host != NULL) || (ok && (strcmp(found, host) != 0 || found_port != port))) {
        printf("FAIL \"%s\" was read as %s port %u\n", text, found ? found : "nothing", found_port);
        failures++;
    }
    g_free(found);
}

static void test_parse(void)
{
    check_parse("example.com", "example.com", 443);
    check_parse("  https://example.com/a?b#c ", "example.com", 443);
    check_parse("https://example.com:8443/a:9", "example.com", 8443);
    check_parse("example.com:444", "example.com", 444);
    check_parse("192.0.2.1", "192.0.2.1", 443);
    check_parse("[2001:db8::1]:444", "2001:db8::1", 444);
    check_parse("2001:db8::1", "2001:db8::1", 443);
    check_parse("b\xC3\xBC" "cher.example", "xn--bcher-kva.example", 443);
    check_parse("", NULL, 0);
    check_parse("https://", NULL, 0);
    check_parse("two words", NULL, 0);
    check_parse("example.com:99999", NULL, 0);
    check_parse("example.com:0", NULL, 0);
}

/* ---- Reading a server's reply ---- */

#define RANDOM32 "0123456789abcdef0123456789abcdef"
/* TLS 1.2 with a Diffie-Hellman cipher, one tiny "certificate" and a 16-bit number */
static const char REPLY[] =
    "\x16\3\3\0\x2A" "\2\0\0\x26\3\3" RANDOM32 "\0\0\x33\0"
    "\x16\3\3\0\x0D" "\x0B\0\0\x09\0\0\6\0\0\3abc"
    "\x16\3\3\0\x0C" "\x0C\0\0\4\0\2\x01\xFF" "\x0E\0\0\0";

static gboolean read_exact(const char *data, gsize n, TlsOffer offer, TlsReply *reply)
{
    guint8 *exact = g_malloc(n + 1);
    memcpy(exact + 1, data, n);
    gboolean done = tls_read_reply(exact + 1, n, offer, reply);
    g_free(exact);
    return done;
}

static void test_replies(void)
{
    TlsReply r = {0};
    gsize n = sizeof REPLY - 1;

    CHECK(read_exact(REPLY, n, OFFER_DHE, &r));
    CHECK(r.answer == ANSWER_YES && r.version == 0x0303 && r.cipher == 0x33 && r.dh_bits == 9);
    CHECK(r.chain->len == 1 && g_bytes_get_size(r.chain->pdata[0]) == 3);
    CHECK(read_exact(REPLY, n, OFFER_TLS12, &r) && r.answer == ANSWER_YES);
    /* Another version or cipher than the one on offer is a no. */
    CHECK(read_exact(REPLY, n, OFFER_TLS11, &r) && r.answer == ANSWER_NO);
    CHECK(read_exact(REPLY, n, OFFER_RC4, &r) && r.answer == ANSWER_NO);
    for (gsize cut = 0; cut < n; cut++)
        CHECK(!read_exact(REPLY, cut, OFFER_DHE, &r));

    CHECK(read_exact("\x15\3\1\0\2\2\x28", 7, OFFER_TLS10, &r) && r.answer == ANSWER_NO);
    CHECK(read_exact("HTTP/1.1 400", 12, OFFER_TLS12, &r) && r.answer == ANSWER_NO);

    GRand *rand = g_rand_new_with_seed(1);
    for (int i = 0; i < 100000; i++) {
        char noise[sizeof REPLY];
        memcpy(noise, REPLY, sizeof noise);
        for (int k = g_rand_int_range(rand, 1, 8); k > 0; k--)
            noise[g_rand_int_range(rand, 0, n)] = (char)g_rand_int(rand);
        read_exact(noise, g_rand_int_range(rand, 0, n + 1), OFFER_DHE, &r);
    }
    g_rand_free(rand);
    tls_reply_clear(&r);
}

/* ---- Wording ---- */

static gboolean says(const SiteReport *report, FindingLevel level, const char *title)
{
    Finding f[MAX_FINDINGS];
    int n = site_report_judge(report, f);
    for (int i = 0; i < n; i++)
        if (f[i].level == level && strcmp(f[i].title, title) == 0)
            return TRUE;
    return FALSE;
}

static int count_problems(const SiteReport *report)
{
    Finding f[MAX_FINDINGS];
    int n = site_report_judge(report, f), problems = 0;
    for (int i = 0; i < n; i++) {
        problems += f[i].level <= FINDING_WARNING;
        CHECK(i == 0 || f[i - 1].level <= f[i].level);
    }
    return problems;
}

static void test_judge(void)
{
    const gint64 day = 86400, now = 2000000000;
    SiteReport good = {.host = (char *)"a.example", .checked = now, .has_certificate = TRUE};
    good.certificate.not_before = now - 30 * day;
    good.certificate.not_after = now + 60 * day;
    for (int i = 0; i < TLS_OFFERS; i++)
        good.offers[i] = i == OFFER_TLS12 || i == OFFER_TLS13 ? ANSWER_YES : ANSWER_NO;
    CHECK(count_problems(&good) == 0);

    SiteReport r = good;
    r.certificate.not_after = now + 5 * day;
    CHECK(says(&r, FINDING_WARNING, "The certificate expires soon"));
    r.certificate.not_before = now - day; /* made to last six days */
    CHECK(count_problems(&r) == 0);
    r.certificate.not_after = now - 1;
    CHECK(says(&r, FINDING_BAD, "The certificate has expired") && count_problems(&r) == 1);

    r = good;
    r.trust = G_TLS_CERTIFICATE_UNKNOWN_CA;
    CHECK(says(&r, FINDING_BAD, "No trusted authority vouches for it"));
    r = good;
    r.certificate.weak_signature = TRUE;
    CHECK(says(&r, FINDING_BAD, "The certificate's signature is weak"));
    r = good;
    r.dh_bits = 1024;
    CHECK(says(&r, FINDING_BAD, "Its key exchange is weak"));
    r = good;
    r.offers[OFFER_BROKEN] = ANSWER_YES;
    r.broken_cipher = 0x0003;
    CHECK(says(&r, FINDING_BAD, "It accepts broken encryption"));

    /* Silence must not pass for a good result. */
    r = good;
    r.offers[OFFER_RC4] = ANSWER_UNKNOWN;
    CHECK(says(&r, FINDING_NOTE, "Some checks got no answer"));
    CHECK(!says(&r, FINDING_GOOD, "It refuses weak encryption"));
}

/* ---- Real servers ---- */

static gboolean run(const char *folder, const char *command)
{
    char **argv = NULL;
    int status = -1;
    gboolean done = g_shell_parse_argv(command, NULL, &argv, NULL) &&
                    g_spawn_sync(folder, argv, NULL,
                                 G_SPAWN_SEARCH_PATH | G_SPAWN_STDOUT_TO_DEV_NULL |
                                     G_SPAWN_STDERR_TO_DEV_NULL,
                                 NULL, NULL, NULL, NULL, &status, NULL) &&
                    g_spawn_check_wait_status(status, NULL);
    g_strfreev(argv);
    return done;
}

static guint16 free_port(void)
{
    GSocketListener *listener = g_socket_listener_new();
    guint16 port = g_socket_listener_add_any_inet_port(listener, NULL, NULL);
    g_socket_listener_close(listener);
    g_object_unref(listener);
    return port;
}

/* Starts openssl's test server with some options and checks it. */
static SiteReport *check_server(const char *folder, const char *options)
{
    guint16 port = free_port();
    char *command = g_strdup_printf("openssl s_server -quiet -accept 127.0.0.1:%u %s", port,
                                    options);
    char **argv = NULL;
    GPid pid;
    SiteReport *report = NULL;
    GError *error = NULL;

    g_shell_parse_argv(command, NULL, &argv, NULL);
    if (g_spawn_async(folder, argv, NULL,
                      G_SPAWN_SEARCH_PATH | G_SPAWN_DO_NOT_REAP_CHILD |
                          G_SPAWN_STDOUT_TO_DEV_NULL | G_SPAWN_STDERR_TO_DEV_NULL,
                      NULL, NULL, &pid, NULL)) {
        for (int i = 0; i < 50 && !report; i++) { /* until it has started */
            g_clear_error(&error);
            g_usleep(100000);
            report = site_check_run("127.0.0.1", port, NULL, &error);
        }
#ifdef _WIN32
        TerminateProcess(pid, 1);
#else
        kill(pid, SIGKILL);
#endif
        g_spawn_close_pid(pid);
    }
    if (!report) {
        printf("FAIL no report for \"%s\": %s\n", options, error ? error->message : "not started");
        failures++;
    }
    g_clear_error(&error);
    g_strfreev(argv);
    g_free(command);
    return report;
}

#define NEW_KEY "openssl req -x509 -nodes -subj /CN=test -addext subjectAltName=IP:127.0.0.1 "

static void test_servers(void)
{
    char *folder = g_dir_make_tmp("netwatch-test-XXXXXX", NULL);
    if (!folder || !run(folder, "openssl version")) {
        puts("site_check: no openssl command, so no real servers were checked");
        g_free(folder);
        return;
    }
    CHECK(run(folder, NEW_KEY "-days 90 -newkey rsa:2048 -keyout good.key -out good.pem"));
    CHECK(run(folder, NEW_KEY "-days 90 -newkey rsa:1024 -sha1 -keyout weak.key -out weak.pem"));

    SiteReport *r = check_server(folder, "-cert good.pem -key good.key");
    if (r) {
        CHECK(r->offers[OFFER_TLS13] == ANSWER_YES && r->offers[OFFER_TLS12] == ANSWER_YES);
        CHECK(r->offers[OFFER_TLS10] == ANSWER_NO && r->offers[OFFER_RC4] == ANSWER_NO);
        CHECK(!strcmp(r->certificate.subject, "test") && !strcmp(r->certificate.key, "RSA 2048"));
        CHECK(says(r, FINDING_BAD, "The certificate is self-signed"));
        CHECK(!(r->trust & G_TLS_CERTIFICATE_BAD_IDENTITY));
        CHECK(count_problems(r) == 1);
        site_report_free(r);
    }
    /* Only TLS 1.3, which hides the certificate from anyone but a real client */
    r = check_server(folder, "-cert good.pem -key good.key -tls1_3");
    if (r) {
        CHECK(r->offers[OFFER_TLS13] == ANSWER_YES && r->offers[OFFER_TLS12] == ANSWER_NO);
        CHECK(r->has_certificate);
        site_report_free(r);
    }
    /* So old that ordinary programs refuse to connect */
    r = check_server(folder, "-cert weak.pem -key weak.key -tls1 -cipher ALL:@SECLEVEL=0");
    if (r) {
        CHECK(r->offers[OFFER_TLS10] == ANSWER_YES && r->offers[OFFER_TLS12] == ANSWER_NO);
        CHECK(r->has_certificate && !strcmp(r->certificate.key, "RSA 1024"));
        CHECK(says(r, FINDING_BAD, "It offers no modern encryption"));
        CHECK(says(r, FINDING_BAD, "The certificate's key is too short"));
        site_report_free(r);
    }
    /* Anonymous ciphers, which prove nothing */
    r = check_server(folder, "-nocert -tls1_2 -cipher aNULL:@SECLEVEL=0");
    if (r) {
        CHECK(r->offers[OFFER_BROKEN] == ANSWER_YES && !r->has_certificate);
        CHECK(says(r, FINDING_BAD, "It accepts broken encryption"));
        site_report_free(r);
    }

    static const char *const files[] = {"good.key", "good.pem", "weak.key", "weak.pem"};
    for (gsize i = 0; i < G_N_ELEMENTS(files); i++) {
        char *path = g_build_filename(folder, files[i], NULL);
        g_unlink(path);
        g_free(path);
    }
    g_rmdir(folder);
    g_free(folder);
}

int main(void)
{
    test_parse();
    test_replies();
    test_judge();
    test_servers();
    if (!failures)
        puts("site_check: all tests passed");
    return failures != 0;
}
