#include "report.h"

#include <string.h>

/* ---- What the ports say ---- */

static void finding_free(gpointer data)
{
    Finding *finding = data;
    g_free(finding->title);
    g_free(finding->detail);
    g_free(finding->advice);
    g_free(finding);
}

/* Takes over the detail. */
static Finding *add_finding(Report *report, Severity risk, guint16 port, char *title,
                            char *detail, const char *advice)
{
    Finding *finding = g_new0(Finding, 1);
    finding->risk = risk;
    finding->port = port;
    finding->title = title;
    finding->detail = detail;
    finding->advice = g_strdup(advice);
    g_ptr_array_add(report->findings, finding);
    return finding;
}

static void G_GNUC_PRINTF(2, 3) add_limit(Report *report, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    g_ptr_array_add(report->limits, g_strdup_vprintf(format, args));
    va_end(args);
}

char *report_service(const ReportPort *port)
{
    char name[80] = "";
    if (port->check)
        service_describe(&port->check->service, name, sizeof name);
    if (name[0]) {
        GString *all = g_string_new(name);
        for (int i = 1; i < port->check->service.n_software; i++) {
            software_describe(&port->check->service.software[i], name, sizeof name);
            g_string_append_printf(all, "%s%s", i == 1 ? " with " : ", ", name);
        }
        char *clean = g_utf8_make_valid(all->str, -1);
        g_string_free(all, TRUE);
        return clean;
    }
    return port->usual[0] ? g_strdup_printf("Unknown, usually %s", port->usual)
                          : g_strdup("Unknown");
}

static void find_flaws(Report *report, const ReportPort *port)
{
    const PortCheck *check = port->check;
    if (!check || check->state != CHECK_DONE)
        return;
    size_t certain = flaws_unconditional(&check->flaws), exploited = 0;
    if (certain == 0)
        return;
    Severity risk = flaws_worst(&check->flaws);
    for (size_t i = 0; i < check->flaws.count; i++)
        exploited += check->flaws.items[i].exploited && !check->flaws.items[i].conditional;
    if (exploited > 0)
        risk = SEVERITY_CRITICAL;
    else if (risk == SEVERITY_NONE)
        risk = SEVERITY_LOW; /* listed, but not scored yet */

    char *name = report_service(port);
    GString *detail = g_string_new(NULL);
    if (exploited > 0 && certain == 1)
        g_string_append(detail, "It is used in real attacks. ");
    else if (exploited > 0)
        g_string_append_printf(detail, "%zu of them %s used in real attacks. ", exploited,
                               exploited == 1 ? "is" : "are");
    g_string_append(detail, "The database lists this version as affected, but that can also "
                            "depend on how the program is set up.");
    if (check->service.distro)
        g_string_append_printf(detail, " %s often fixes flaws without changing the version "
                               "number, so some may already be fixed.", check->service.distro);
    Finding *finding = add_finding(
        report, risk, port->port,
        g_strdup_printf("%s has %zu known flaw%s", name, certain, certain == 1 ? "" : "s"),
        g_string_free(detail, FALSE), "Install the latest updates for this program.");
    finding->flaws = &check->flaws;
    g_free(name);
}

/* Services that are a risk whatever their version. */
typedef struct {
    const char *protocol; /* as recognised from its replies, or NULL */
    guint16 port;         /* else goes by the port number */
    gboolean needs_version; /* it told its version without asking for a password */
    gboolean plain_only;    /* fine over TLS */
    Severity risk;
    const char *title, *detail, *advice;
} Exposure;

static const Exposure EXPOSURES[] = {
    { "Telnet", 0, FALSE, TRUE, SEVERITY_HIGH, "Telnet is open",
      "Telnet sends everything unencrypted, passwords included.",
      "Turn Telnet off and use SSH instead." },
    { "Redis", 0, TRUE, FALSE, SEVERITY_HIGH, "Redis answers without a password",
      "Anyone who can reach this port can read and change its data.",
      "Set a password, and let only the programs that need it connect." },
    { "Memcached", 0, TRUE, FALSE, SEVERITY_HIGH, "Memcached answers without a password",
      "Anyone who can reach this port can read and change its data.",
      "Let only the programs that need it connect." },
    { "MySQL", 0, FALSE, FALSE, SEVERITY_MEDIUM, "A database can be reached",
      "Databases are seldom meant to be reached over a network, and attackers try passwords on "
      "them.", "Let only the programs that need it connect." },
    { "FTP", 0, FALSE, TRUE, SEVERITY_MEDIUM, "FTP is open",
      "Unless encryption is set up, FTP sends passwords and files unencrypted.",
      "Use SFTP instead, or require encryption." },
    { "VNC", 0, FALSE, FALSE, SEVERITY_MEDIUM, "Remote control (VNC) is open",
      "VNC gives control of the screen, often behind nothing but a short password.",
      "Turn it off when unused, or make it reachable only through a VPN or SSH." },
    { NULL, 3389, FALSE, FALSE, SEVERITY_MEDIUM, "Remote Desktop seems to be open",
      "This port number is used by Windows Remote Desktop, a common target for password guessing.",
      "Turn it off when unused, or make it reachable only through a VPN." },
    { NULL, 445, FALSE, FALSE, SEVERITY_MEDIUM, "Windows file sharing seems to be open",
      "This port number is used by Windows file sharing, which ransomware uses to spread.",
      "Keep it off networks you don't trust, such as public Wi-Fi." },
    { "HTTP", 0, FALSE, TRUE, SEVERITY_LOW, "A web page without encryption",
      "Anyone in between can read what is sent, including passwords.",
      "Offer the page over HTTPS if people sign in on it." },
};

static gboolean is_exposed(const Exposure *exposure, const ReportPort *port)
{
    const Service *service = port->check ? &port->check->service : NULL;
    if (!exposure->protocol)
        return port->port == exposure->port && !(service && service->protocol[0]);
    if (!service || g_ascii_strcasecmp(service->protocol, exposure->protocol) != 0 ||
        (exposure->plain_only && service->tls))
        return FALSE;
    return !exposure->needs_version ||
           (service->n_software > 0 && service->software[0].version[0]);
}

static void find_exposures(Report *report, const ReportPort *port)
{
    for (guint i = 0; i < G_N_ELEMENTS(EXPOSURES); i++) {
        const Exposure *exposure = &EXPOSURES[i];
        if (is_exposed(exposure, port))
            add_finding(report, exposure->risk, port->port, g_strdup(exposure->title),
                        g_strdup(exposure->detail), exposure->advice);
    }
}

static int compare_findings(gconstpointer a, gconstpointer b)
{
    const Finding *x = *(Finding *const *)a, *y = *(Finding *const *)b;
    if (x->risk != y->risk)
        return (int)y->risk - (int)x->risk;
    return (int)x->port - (int)y->port;
}

/* ---- What can't be told ---- */

static void find_limits(Report *report, const ReportScan *scan)
{
    guint unchecked = 0, pending = 0, failed = 0, unknown = 0;

    for (guint i = 0; i < scan->n_ports; i++) {
        const ReportPort *port = &scan->ports[i];
        if (port->checking || (port->check && port->check->state == CHECK_LOOKING_UP))
            pending++;
        else if (!port->check)
            unchecked++;
        else if (port->check->state == CHECK_FAILED)
            failed++;
        else if (port->check->state == CHECK_NO_VERSION)
            unknown++;
    }
    if (scan->stopped)
        add_limit(report, "The scan was stopped early, so open ports can be missing.");
    if (scan->failed > 0)
        add_limit(report, "%u port%s could not be tested.", scan->failed,
                  scan->failed == 1 ? "" : "s");
    if (pending > 0)
        add_limit(report, "The check for known flaws was still running for %u port%s when this "
                          "report was saved.", pending, pending == 1 ? "" : "s");
    if (failed > 0)
        add_limit(report, "The flaw database could not be reached for %u port%s.", failed,
                  failed == 1 ? "" : "s");
    if (unchecked > 0)
        add_limit(report, "%u open port%s not checked for known flaws.", unchecked,
                  unchecked == 1 ? " was" : "s were");
    if (unknown > 0)
        add_limit(report, "%u open port%s no version that could be looked up, so flaws there are "
                          "unknown.", unknown, unknown == 1 ? " showed" : "s showed");
    if (g_str_has_prefix(scan->address, "127.") || strcmp(scan->address, "::1") == 0)
        add_limit(report, "The computer scanned itself. Some of these ports may not be reachable "
                          "from other devices, which makes them less of a risk.");
    if (scan->first > 1 || scan->last < 65535)
        add_limit(report, "Only TCP ports %u to %u were checked.", scan->first, scan->last);
    else
        add_limit(report, "Only TCP was checked, not UDP.");
}

Report *report_new(const ReportScan *scan)
{
    Report *report = g_new0(Report, 1);
    report->findings = g_ptr_array_new_with_free_func(finding_free);
    report->limits = g_ptr_array_new_with_free_func(g_free);
    for (guint i = 0; i < scan->n_ports; i++) {
        find_flaws(report, &scan->ports[i]);
        find_exposures(report, &scan->ports[i]);
    }
    g_ptr_array_sort(report->findings, compare_findings);
    find_limits(report, scan);

    guint n = report->findings->len;
    if (n > 0) {
        report->risk = ((Finding *)g_ptr_array_index(report->findings, 0))->risk;
        report->summary = g_strdup_printf("%u thing%s to look at, on %u open port%s.", n,
                                          n == 1 ? "" : "s", scan->open,
                                          scan->open == 1 ? "" : "s");
    } else if (scan->open > 0) {
        report->risk = SEVERITY_LOW; /* every open port is a way in */
        report->summary = g_strdup_printf("%u open port%s, and nothing known to be wrong with "
                                          "%s. Close what isn't needed.", scan->open,
                                          scan->open == 1 ? "" : "s",
                                          scan->open == 1 ? "it" : "them");
    } else {
        report->summary = g_strdup("No open ports were found, so there is no way in that this "
                                   "scan could see.");
    }
    return report;
}

void report_free(Report *report)
{
    g_ptr_array_unref(report->findings);
    g_ptr_array_unref(report->limits);
    g_free(report->summary);
    g_free(report);
}

const char *report_risk_name(Severity risk)
{
    static const char *const names[] = { "No risk found", "Low risk", "Medium risk", "High risk",
                                         "Critical risk" };
    return names[risk];
}

/* ---- Web page ---- */

static const char STYLE[] =
    ":root{--ink:#0b2b30;--paper:#fff;--soft:#e6eeec;--dim:#4d686c;--critical:#a82208;"
    "--high:#b8350f;--medium:#7d5605;--low:#0b7272;--none:#0b7272}"
    "*{box-sizing:border-box}"
    "body{margin:0;background:var(--soft);color:var(--ink);"
    "font:16px/1.5 system-ui,'Segoe UI',Cantarell,sans-serif}"
    "main{max-width:860px;margin:32px auto;background:var(--paper);border-radius:22px;"
    "padding:40px 48px}"
    "h1,h2,h3,p{margin:0}h1{font-size:1.7em;line-height:1.25;overflow-wrap:anywhere}h2{font-size:1.35em;margin:36px 0 12px}"
    "h3{font-size:1.05em}.dim{color:var(--dim)}"
    ".rating{color:#fff;border-radius:18px;padding:22px 26px;margin:22px 0}"
    ".rating b{display:block;font-size:2.4em;font-weight:900;line-height:1.15;"
    "letter-spacing:-.02em}"
    "dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:14px 20px;"
    "margin:0}dt{color:var(--dim);font-size:.85em}dd{margin:0;font-weight:700;"
    "overflow-wrap:anywhere}"
    ".finding{border-left:5px solid;padding:4px 0 4px 18px;margin:0 0 24px}"
    ".finding p{margin-top:4px}.tag{font-weight:700}"
    ".critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}"
    ".low,.none{color:var(--low)}.finding>*{color:var(--ink)}"
    ".finding>.tag{color:inherit}"
    ".rating.critical{background:var(--critical)}.rating.high{background:var(--high)}"
    ".rating.medium{background:var(--medium)}.rating.low,.rating.none{background:var(--low)}"
    ".rating{color:#fff!important}"
    ".flaws{list-style:none;padding:0;margin:12px 0 0}"
    ".flaws li{border-top:1px solid var(--soft);padding:8px 0;font-size:.92em;"
    "overflow-wrap:anywhere}"
    "a{color:inherit;font-weight:700}"
    ".scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}"
    "th{text-align:left;color:var(--dim);font-size:.85em}"
    "th,td{padding:8px 12px 8px 0;border-bottom:1px solid var(--soft);vertical-align:top}"
    "td{font-variant-numeric:tabular-nums}td:first-child{font-weight:800}"
    "footer{margin-top:36px;font-size:.85em;color:var(--dim)}footer p{margin-top:8px}"
    "@media(max-width:640px){main{margin:0;border-radius:0;padding:24px 18px}}"
    "@media print{body{background:none}main{margin:0;padding:0;max-width:none}"
    ".finding,tr,li{break-inside:avoid}h2{break-after:avoid}"
    ".rating{print-color-adjust:exact;-webkit-print-color-adjust:exact}}";

/* Everything that came from the network or the user goes through here. */
static void G_GNUC_PRINTF(2, 3) put(GString *html, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    char *text = g_markup_vprintf_escaped(format, args);
    va_end(args);
    g_string_append(html, text);
    g_free(text);
}

static char *valid(const char *text)
{
    return g_utf8_make_valid(text ? text : "", -1);
}

static const char *risk_class(Severity risk)
{
    static const char *const names[] = { "none", "low", "medium", "high", "critical" };
    return names[risk];
}

static void put_fact(GString *html, const char *name, const char *value)
{
    char *clean = valid(value);
    put(html, "<div><dt>%s</dt><dd>%s</dd></div>", name, clean);
    g_free(clean);
}

static void put_flaws(GString *html, const FlawList *flaws)
{
    g_string_append(html, "<ul class=\"flaws\">");
    for (size_t i = 0; i < flaws->count && i < REPORT_MAX_FLAWS; i++) {
        const Flaw *flaw = &flaws->items[i];
        char *summary = valid(flaw->summary);
        put(html, "<li><a href=\"https://nvd.nist.gov/vuln/detail/%s\">%s</a> · ", flaw->id,
            flaw->id);
        put(html, "<span class=\"tag %s\">", risk_class(flaw->severity));
        if (flaw->score > 0)
            put(html, "%.1f ", flaw->score);
        char *software = valid(flaw->software);
        put(html, "%s</span> · %s%s%s<br>%s</li>", severity_name(flaw->severity), software,
            flaw->exploited ? " · used in real attacks" : "",
            flaw->conditional ? " · only affects some setups" : "", summary);
        g_free(software);
        g_free(summary);
    }
    g_string_append(html, "</ul>");
    if (flaws->count > REPORT_MAX_FLAWS)
        put(html, "<p class=\"dim\">The %d most pressing of %zu listed flaws.</p>",
            REPORT_MAX_FLAWS, flaws->count);
}

static void put_findings(GString *html, const Report *report)
{
    g_string_append(html, "<h2>Findings</h2>");
    if (report->findings->len == 0)
        g_string_append(html, "<p>Nothing that needs attention.</p>");
    for (guint i = 0; i < report->findings->len; i++) {
        const Finding *finding = g_ptr_array_index(report->findings, i);
        put(html, "<section class=\"finding %s\"><p class=\"tag\">%s · port %u</p><h3>%s</h3>"
                  "<p>%s</p><p><b>What to do:</b> %s</p>",
            risk_class(finding->risk), report_risk_name(finding->risk), finding->port,
            finding->title, finding->detail, finding->advice);
        if (finding->flaws)
            put_flaws(html, finding->flaws);
        g_string_append(html, "</section>");
    }
}

static void put_ports(GString *html, const ReportScan *scan)
{
    if (scan->n_ports == 0)
        return;
    g_string_append(html, "<h2>Open ports</h2><div class=\"scroll\"><table><tr><th>Port</th>"
                          "<th>Service</th><th>Answered in</th></tr>");
    for (guint i = 0; i < scan->n_ports; i++) {
        char *service = report_service(&scan->ports[i]);
        put(html, "<tr><td>%u</td><td>%s</td><td>%.2f ms</td></tr>", scan->ports[i].port, service,
            scan->ports[i].latency_ms);
        g_free(service);
    }
    g_string_append(html, "</table></div>");
}

GBytes *report_html(const ReportScan *scan)
{
    Report *report = report_new(scan);
    GString *html = g_string_new(NULL);
    char *target = valid(scan->target);
    char *when = g_date_time_format(scan->when, "%-d %B %Y, %H:%M");
    char *ports = g_strdup_printf("%u to %u", scan->first, scan->last);
    char *counts = g_strdup_printf("%u open, %u closed, %u filtered", scan->open, scan->closed,
                                   scan->filtered);
    char *seconds = g_strdup_printf("%.1f seconds", scan->seconds);

    /* The policy keeps the page harmless even if a server's text got through. */
    put(html, "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
              "<meta http-equiv=\"Content-Security-Policy\" "
              "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
              "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
              "<title>Security report for %s</title><style>", target);
    g_string_append(html, STYLE);
    put(html, "</style></head><body><main><header><p class=\"dim\">NetWatch security report</p>"
              "<h1>%s</h1></header>", target);
    put(html, "<div class=\"rating %s\"><b>%s</b>%s</div><dl>", risk_class(report->risk),
        report_risk_name(report->risk), report->summary);
    put_fact(html, "Address", scan->address);
    put_fact(html, "Scanned", when);
    put_fact(html, "Took", seconds);
    put_fact(html, "TCP ports", ports);
    put_fact(html, "Result", counts);
    g_string_append(html, "</dl>");
    put_findings(html, report);
    put_ports(html, scan);
    g_string_append(html, "<h2>What this report can't tell</h2><ul>");
    for (guint i = 0; i < report->limits->len; i++)
        put(html, "<li>%s</li>", (char *)g_ptr_array_index(report->limits, i));
    put(html, "</ul><footer><p>%s</p><p>%s</p></footer></main></body></html>\n",
        REPORT_RATING_NOTE,
        "Uses data from the NVD API but is not endorsed or certified by the NVD.");

    g_free(target);
    g_free(when);
    g_free(ports);
    g_free(counts);
    g_free(seconds);
    report_free(report);
    return g_string_free_to_bytes(html);
}
