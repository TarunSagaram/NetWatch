/* The rating, and both kinds of file. With a folder as argument, it also leaves
 * an example of each there. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/report.h"

/* The font library keeps its caches until the program ends. */
const char *__lsan_default_suppressions(void);
const char *__lsan_default_suppressions(void) { return "leak:libfontconfig"; }

static Flaw flaw(const char *id, double score, Severity severity)
{
    Flaw made = { .software = "OpenSSH 8.2", .score = score, .severity = severity, .summary = (char *)"Something is wrong." };
    g_strlcpy(made.id, id, sizeof made.id);
    return made;
}

static ReportScan scan_of(ReportPort *ports, guint n)
{
    return (ReportScan){ .target = "server.test", .address = "192.0.2.5",
                         .when = g_date_time_new_local(2026, 1, 2, 15, 4, 0), .seconds = 1.5,
                         .first = 1, .last = 1024, .open = n, .closed = 1024 - n, .ports = ports,
                         .n_ports = n };
}

static Severity rate(ReportPort *ports, guint n, guint findings)
{
    ReportScan scan = scan_of(ports, n);
    Report *report = report_new(&scan);
    Severity risk = report->risk;
    assert(report->findings->len == findings);
    assert(report->limits->len > 0);
    report_free(report);
    g_date_time_unref(scan.when);
    return risk;
}

static PortCheck check_of(const char *protocol, const char *name, const char *version)
{
    PortCheck check = { .state = CHECK_DONE, .service = { .n_software = 1 } };
    g_strlcpy(check.service.protocol, protocol, sizeof check.service.protocol);
    g_strlcpy(check.service.software[0].name, name, sizeof check.service.software[0].name);
    g_strlcpy(check.service.software[0].version, version,
              sizeof check.service.software[0].version);
    return check;
}

static void test_rating(void)
{
    assert(rate(NULL, 0, 0) == SEVERITY_NONE);

    PortCheck ssh = check_of("SSH", "OpenSSH", "9.6");
    ReportPort port = { .port = 22, .usual = "ssh", .check = &ssh };
    assert(rate(&port, 1, 0) == SEVERITY_LOW); /* an open port is never no risk */

    Flaw flaws[] = { flaw("CVE-2024-1", 7.5, SEVERITY_HIGH), flaw("CVE-2024-2", 5, SEVERITY_MEDIUM) };
    ssh.flaws = (FlawList){ flaws, 2 };
    assert(rate(&port, 1, 1) == SEVERITY_HIGH);
    flaws[0].conditional = true;
    assert(rate(&port, 1, 1) == SEVERITY_MEDIUM);
    flaws[0].exploited = true; /* but only on some setups */
    assert(rate(&port, 1, 1) == SEVERITY_MEDIUM);
    flaws[1].exploited = true;
    assert(rate(&port, 1, 1) == SEVERITY_CRITICAL);
    ssh.state = CHECK_FAILED; /* nothing may be concluded from half an answer */
    assert(rate(&port, 1, 0) == SEVERITY_LOW);

    PortCheck telnet = check_of("Telnet", "", "");
    telnet.service.n_software = 0;
    port = (ReportPort){ .port = 2323, .usual = "", .check = &telnet };
    assert(rate(&port, 1, 1) == SEVERITY_HIGH);
    telnet.service.tls = true;
    assert(rate(&port, 1, 0) == SEVERITY_LOW);

    PortCheck redis = check_of("Redis", "Redis", "7.2");
    port = (ReportPort){ .port = 6379, .usual = "redis", .check = &redis };
    assert(rate(&port, 1, 1) == SEVERITY_HIGH);
    redis.service.software[0].version[0] = '\0'; /* it asked for a password */
    assert(rate(&port, 1, 0) == SEVERITY_LOW);

    port = (ReportPort){ .port = 445, .usual = "microsoft-ds" };
    assert(rate(&port, 1, 1) == SEVERITY_MEDIUM);
    port.check = &ssh; /* it turned out to be something else */
    assert(rate(&port, 1, 0) == SEVERITY_LOW);

    PortCheck web = check_of("HTTP", "Apache", "2.4.1");
    g_strlcpy(web.service.software[1].name, "PHP", sizeof web.service.software[1].name);
    web.service.n_software = 2;
    port.check = &web;
    char *service = report_service(&port);
    assert(strcmp(service, "Apache 2.4.1 with PHP") == 0);
    g_free(service);
}

static void save(const char *folder, const char *name, GBytes *bytes)
{
    char *path = g_build_filename(folder, name, NULL);
    gsize size;
    const char *data = g_bytes_get_data(bytes, &size);
    assert(g_file_set_contents(path, data, (gssize)size, NULL));
    g_free(path);
}

static void test_files(const char *folder)
{
    static const char attack[] = "<script>alert(1)</script>";
    Flaw flaws[14];
    PortCheck checks[60];
    ReportPort ports[60];

    for (int i = 0; i < 14; i++) {
        char id[24];
        g_snprintf(id, sizeof id, "CVE-2024-%d", 1000 + i);
        flaws[i] = flaw(id, 9.8 - i * 0.5, i < 2 ? SEVERITY_CRITICAL : i < 6 ? SEVERITY_HIGH
                                                                             : SEVERITY_MEDIUM);
        flaws[i].summary = (char *)(i == 1 ? attack : "A long enough description of what goes "
            "wrong to run over the end of the line, as the real ones in the database nearly "
            "always do, so that wrapping shows.");
    }
    flaws[0].exploited = true;
    for (int i = 0; i < 60; i++) {
        checks[i] = i % 3 ? check_of("HTTP", "nginx", "1.18.0") : check_of("SSH", "OpenSSH", "8.2");
        ports[i] = (ReportPort){ .port = (guint16)(i + 20), .latency_ms = 0.4, .usual = "",
                                 .check = &checks[i] };
    }
    checks[0].flaws = (FlawList){ flaws, 14 };
    checks[0].service.distro = "Ubuntu";
    g_strlcpy(checks[1].service.software[0].name, attack, sizeof checks[1].service.software[0].name);
    checks[2].service.software[0].name[0] = '\xFF'; /* not text */

    ReportScan scan = scan_of(ports, 60);
    GBytes *html = report_html(&scan), *pdf = report_pdf(&scan);
    gsize size;
    const char *text = g_bytes_get_data(html, &size);
    assert(g_utf8_validate(text, (gssize)size, NULL));
    assert(g_strstr_len(text, (gssize)size, "Critical risk"));
    assert(g_strstr_len(text, (gssize)size, "CVE-2024-1009"));
    assert(!g_strstr_len(text, (gssize)size, "CVE-2024-1010")); /* only the worst ten */
    assert(!g_strstr_len(text, (gssize)size, "<script"));
    text = g_bytes_get_data(pdf, &size);
    assert(size > 5000 && memcmp(text, "%PDF-", 5) == 0);
    if (folder) {
        save(folder, "example.html", html);
        save(folder, "example.pdf", pdf);
    }
    g_bytes_unref(html);
    g_bytes_unref(pdf);
    g_date_time_unref(scan.when);
}

int main(int argc, char *argv[])
{
    test_rating();
    test_files(argc > 1 ? argv[1] : NULL);
    puts("report: all tests passed");
    return 0;
}
