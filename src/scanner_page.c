#include "scanner_page.h"

#include "checker.h"
#include "flaw_view.h"
#include "nvd.h"
#include "port_map.h"
#include "report_button.h"
#include "scanner.h"
#include "table.h"

#include <errno.h>
#include <netdb.h>
#include <string.h>

/* How often the window picks up results from the scan thread. */
#define REFRESH_MS 50

/* A machine with more open ports than this is most likely a decoy that accepts
 * everything, so only the first ones are checked. */
#define MAX_CHECKED 200

/* ---- One row of the results table ---- */

#define PORT_TYPE_ROW (port_row_get_type())
G_DECLARE_FINAL_TYPE(PortRow, port_row, PORT, ROW, GObject)

struct _PortRow {
    GObject parent;
    guint16 port;
    double latency_ms;
    char usual[64];    /* the name registered for the port number */
    gboolean checking; /* waiting to hear what it runs */
    PortCheck *check;  /* NULL until then */
};
G_DEFINE_FINAL_TYPE(PortRow, port_row, G_TYPE_OBJECT)

static guint row_changed;

static void port_row_finalize(GObject *object)
{
    g_clear_pointer(&PORT_ROW(object)->check, port_check_unref);
    G_OBJECT_CLASS(port_row_parent_class)->finalize(object);
}

static void port_row_class_init(PortRowClass *klass)
{
    G_OBJECT_CLASS(klass)->finalize = port_row_finalize;
    row_changed = g_signal_new("changed", PORT_TYPE_ROW, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                               NULL, G_TYPE_NONE, 0);
}
static void port_row_init(PortRow *row) { (void)row; }

/* ---- A scan running on its own thread ---- */

typedef struct {
    guint16 port;
    double latency_ms;
} OpenPort;

typedef struct {
    GThread *thread;
    char *host;
    ScanConfig config;
    atomic_bool cancel;

    GMutex lock; /* guards everything below */
    GCond may_scan_changed;
    gboolean may_scan; /* set once "scan-started" has been emitted */
    GArray *found; /* OpenPort, not yet shown */
    unsigned counts[PORT_FAILED + 1];
    guint8 states[65536]; /* PortState or PORT_PENDING, by port */
    char address[NI_MAXHOST];
    gboolean finished;
    char *error;
} Job;

static void job_on_result(uint16_t port, PortState state, double latency_ms, void *user)
{
    Job *job = user;
    g_mutex_lock(&job->lock);
    job->counts[state]++;
    job->states[port] = state;
    if (state == PORT_OPEN) {
        OpenPort open = { port, latency_ms };
        g_array_append_val(job->found, open);
    }
    g_mutex_unlock(&job->lock);
}

static gpointer job_thread(gpointer data)
{
    Job *job = data;
    char *error = NULL;

    int rc = scan_resolve(job->host, &job->config.target);
    if (rc != 0) {
        error = g_strdup_printf("Can't find “%s”: %s", job->host, gai_strerror(rc));
    } else {
        g_mutex_lock(&job->lock);
        scan_target_to_string(&job->config.target, job->address, sizeof job->address);
        /* Let listeners get ready before the first packet leaves. */
        while (!job->may_scan)
            g_cond_wait(&job->may_scan_changed, &job->lock);
        g_mutex_unlock(&job->lock);
        rc = scan_run(&job->config, job_on_result, job, &job->cancel, NULL);
        if (rc == -ENETUNREACH)
            error = g_strdup_printf("This computer has no route to %s", job->address);
        else if (rc != 0)
            error = g_strdup_printf("The scan failed: %s", g_strerror(-rc));
    }

    g_mutex_lock(&job->lock);
    job->error = error;
    job->finished = TRUE;
    g_mutex_unlock(&job->lock);
    return NULL;
}

static Job *job_start(const char *host, guint16 first, guint16 last, int timeout_ms)
{
    Job *job = g_new0(Job, 1);
    job->host = g_strdup(host);
    memset(job->states, PORT_PENDING, sizeof job->states);
    job->config.first_port = first;
    job->config.last_port = last;
    job->config.timeout_ms = timeout_ms;
    job->config.max_inflight = SCAN_DEFAULT_INFLIGHT;
    job->found = g_array_new(FALSE, FALSE, sizeof(OpenPort));
    g_mutex_init(&job->lock);
    g_cond_init(&job->may_scan_changed);
    job->thread = g_thread_new("scan", job_thread, job);
    return job;
}

static void job_allow_scan(Job *job)
{
    g_mutex_lock(&job->lock);
    job->may_scan = TRUE;
    g_cond_signal(&job->may_scan_changed);
    g_mutex_unlock(&job->lock);
}

static void job_free(Job *job)
{
    atomic_store(&job->cancel, true);
    job_allow_scan(job);
    g_thread_join(job->thread);
    g_array_unref(job->found);
    g_mutex_clear(&job->lock);
    g_cond_clear(&job->may_scan_changed);
    g_free(job->host);
    g_free(job->error);
    g_free(job);
}

/* ---- The page ---- */

enum { RANGE_COMMON, RANGE_ALL, RANGE_CUSTOM, N_RANGES };

struct _ScannerPage {
    AdwBin parent;

    GtkWidget *bar, *body, *map_panel, *results_panel;
    GtkWidget *target, *segments, *ranges[N_RANGES], *options, *button;
    GtkWidget *custom, *first, *last, *timeout;
    GtkWidget *headline, *status, *map;
    GtkWidget *stat_open, *stat_closed, *stat_filtered, *stat_time;
    GtkWidget *check_flaws; /* the switch */
    GtkWidget *results, *empty, *table, *checks, *report;
    GtkWidget *panels, *details, *details_title; /* the list, or one port */
    GtkColumnViewColumn *latency;
    GListStore *rows;
    PortRow *shown; /* the port in the details, or NULL */

    Job *job;
    Checker *checker; /* runs after a scan; NULL before the first one */
    guint asking;     /* ports being asked what they run */
    guint refresh_id;
    gint64 started_us;
    guint total;
    gboolean announced; /* "scan-started" was emitted for this job */
    char *next_target;  /* to scan once this job has stopped, or NULL */
    ReportScan scanned; /* the finished scan, without its ports; owns its texts */
};
G_DEFINE_FINAL_TYPE(ScannerPage, scanner_page, ADW_TYPE_BIN)

enum { SCAN_STARTED, SCAN_FINISHED, PORTS_ASKED, N_SIGNALS };
static guint signals[N_SIGNALS];

static void G_GNUC_PRINTF(2, 3) set_text(GtkWidget *label, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    char *text = g_strdup_vprintf(format, args);
    va_end(args);
    gtk_label_set_text(GTK_LABEL(label), text);
    g_free(text);
}

static void show_empty(ScannerPage *self, const char *text)
{
    gtk_label_set_text(GTK_LABEL(self->empty), text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->results), "empty");
}

static void show_headline(ScannerPage *self, guint open, const char *otherwise)
{
    if (open > 0) {
        set_text(self->headline, "%'u open", open);
        gtk_widget_add_css_class(self->headline, "found");
    } else {
        gtk_label_set_text(GTK_LABEL(self->headline), otherwise);
        gtk_widget_remove_css_class(self->headline, "found");
    }
}

static void get_range(ScannerPage *self, guint16 *first, guint16 *last)
{
    *first = 1;
    *last = 1024;
    if (gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(self->ranges[RANGE_ALL]))) {
        *last = 65535;
    } else if (gtk_toggle_button_get_active(
                   GTK_TOGGLE_BUTTON(self->ranges[RANGE_CUSTOM]))) {
        *first = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(self->first));
        *last = gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(self->last));
    }
}

static void set_asking(ScannerPage *self, guint asking)
{
    gboolean ended = self->asking > 0 && asking == 0;
    self->asking = asking;
    if (ended)
        g_signal_emit(self, signals[PORTS_ASKED], 0);
}

gboolean scanner_page_is_asking(ScannerPage *self)
{
    return self->asking > 0;
}

static void show_list(ScannerPage *self)
{
    g_clear_object(&self->shown);
    gtk_stack_set_visible_child_name(GTK_STACK(self->panels), "list");
}

static void set_checks(ScannerPage *self, const char *text)
{
    gtk_label_set_text(GTK_LABEL(self->checks), text);
    gtk_widget_set_visible(self->checks, text[0] != '\0');
}

static void forget_scan(ScannerPage *self)
{
    g_free((char *)self->scanned.target);
    g_free((char *)self->scanned.address);
    g_clear_pointer(&self->scanned.when, g_date_time_unref);
    self->scanned = (ReportScan){ 0 };
}

/* Puts the page back to "nothing scanned yet" for the chosen range. */
static void show_ready(ScannerPage *self)
{
    guint16 first, last;
    g_clear_pointer(&self->checker, checker_cancel);
    set_asking(self, 0);
    show_list(self);
    set_checks(self, "");
    forget_scan(self);
    gtk_widget_set_sensitive(self->report, FALSE);
    get_range(self, &first, &last);
    port_map_reset(PORT_MAP(self->map), first, last);
    g_list_store_remove_all(self->rows);
    show_headline(self, 0, "Ready");
    if (first == last)
        set_text(self->status, "Port %u", first);
    else
        set_text(self->status, "%'u ports, from %u to %u", last - first + 1u, first, last);
    GtkWidget *stats[] = { self->stat_open, self->stat_closed, self->stat_filtered,
                           self->stat_time };
    for (guint i = 0; i < G_N_ELEMENTS(stats); i++)
        gtk_label_set_text(GTK_LABEL(stats[i]), "–");
    show_empty(self, "Open ports will be listed here.");
}

static void set_running(ScannerPage *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Scan");
    if (running)
        gtk_widget_add_css_class(self->button, "stop");
    else
        gtk_widget_remove_css_class(self->button, "stop");
    GtkWidget *inputs[] = { self->target, self->segments, self->options, self->custom };
    for (guint i = 0; i < G_N_ELEMENTS(inputs); i++)
        gtk_widget_set_sensitive(inputs[i], !running);
    gtk_widget_set_sensitive(self->button, TRUE);
}

/* ---- Checking the open ports for known flaws ---- */

static PortRow *row_at(ScannerPage *self, guint i)
{
    PortRow *row = g_list_model_get_item(G_LIST_MODEL(self->rows), i);
    if (row)
        g_object_unref(row); /* the store keeps it */
    return row;
}

static void show_details(ScannerPage *self)
{
    set_text(self->details_title, "Port %u", self->shown->port);
    gtk_scrolled_window_set_child(
        GTK_SCROLLED_WINDOW(self->details),
        flaw_view_new(self->shown->check, self->shown->usual, self->shown->latency_ms));
}

/* Says how far the checks are, or what they found. */
static void show_progress(ScannerPage *self)
{
    guint asking = 0, looking = 0, flawed = 0, failed = 0, clean = 0;
    PortRow *row;
    for (guint i = 0; (row = row_at(self, i)); i++) {
        asking += row->checking;
        if (!row->check)
            continue;
        looking += row->check->state == CHECK_LOOKING_UP;
        failed += row->check->state == CHECK_FAILED;
        flawed += flaws_unconditional(&row->check->flaws) > 0;
        clean += row->check->state == CHECK_DONE;
    }
    clean -= flawed;
    set_asking(self, asking);

    if (asking > 0)
        set_checks(self, "Asking each port what it runs…");
    else if (looking > 0)
        set_checks(self, "Looking up known flaws. This can take a minute.");
    else if (flawed == 1)
        set_checks(self, "1 port runs software with known flaws. Choose it for details.");
    else if (flawed > 1)
        set_text(self->checks, "%u ports run software with known flaws. Choose one for "
                               "details.", flawed);
    else if (failed > 0)
        set_checks(self, "Couldn't look up known flaws. Choose a port to see why.");
    else if (clean > 0)
        set_checks(self, "No known flaws in the versions that could be identified.");
    else
        set_checks(self, "No port showed a version that can be looked up.");
}

static void on_check(PortCheck *check, gpointer data)
{
    ScannerPage *self = data;
    PortRow *row;
    guint i = 0;
    while ((row = row_at(self, i)) && row->port != check->port)
        i++;
    if (!row)
        return;
    g_clear_pointer(&row->check, port_check_unref);
    row->check = port_check_ref(check);
    row->checking = FALSE;
    g_signal_emit(row, row_changed, 0);
    /* The new text can change the row's place. */
    gtk_sorter_changed(gtk_column_view_get_sorter(GTK_COLUMN_VIEW(self->table)),
                       GTK_SORTER_CHANGE_DIFFERENT);
    if (row == self->shown)
        show_details(self);
    show_progress(self);
}

static void check_open_ports(ScannerPage *self, const Job *job)
{
    PortRow *row;
    if (!gtk_switch_get_active(GTK_SWITCH(self->check_flaws)) || !row_at(self, 0))
        return;
    self->checker = checker_new(&job->config.target, job->host, on_check, self);
    for (guint i = 0; i < MAX_CHECKED && (row = row_at(self, i)); i++) {
        row->checking = TRUE;
        checker_add(self->checker, row->port);
        g_signal_emit(row, row_changed, 0);
    }
    show_progress(self);
}

/* ---- Saving a report ---- */

static void remember_scan(ScannerPage *self, const Job *job, gboolean stopped)
{
    forget_scan(self);
    self->scanned = (ReportScan){
        .target = g_strdup(job->host), .address = g_strdup(job->address),
        .when = g_date_time_new_now_local(),
        .seconds = (g_get_monotonic_time() - self->started_us) / 1e6,
        .first = job->config.first_port, .last = job->config.last_port,
        .open = job->counts[PORT_OPEN], .closed = job->counts[PORT_CLOSED],
        .filtered = job->counts[PORT_FILTERED], .failed = job->counts[PORT_FAILED],
        .stopped = stopped,
    };
    gtk_widget_set_sensitive(self->report, TRUE);
}

static int compare_report_ports(gconstpointer a, gconstpointer b)
{
    return (int)((const ReportPort *)a)->port - (int)((const ReportPort *)b)->port;
}

static GBytes *on_make_report(gboolean pdf, gpointer data)
{
    ScannerPage *self = data;
    GArray *ports = g_array_new(FALSE, FALSE, sizeof(ReportPort));
    GListModel *rows = G_LIST_MODEL(self->rows);
    PortRow *row;
    for (guint i = 0; (row = g_list_model_get_item(rows, i)); i++) {
        ReportPort port = { .port = row->port, .latency_ms = row->latency_ms,
                            .usual = row->usual, .check = row->check,
                            .checking = row->checking };
        g_array_append_val(ports, port);
        g_object_unref(row); /* the store keeps it */
    }
    g_array_sort(ports, compare_report_ports);
    ReportScan scan = self->scanned;
    scan.ports = (ReportPort *)ports->data;
    scan.n_ports = ports->len;
    GBytes *report = pdf ? report_pdf(&scan) : report_html(&scan);
    g_array_unref(ports);
    return report;
}

static void on_report_saved(const char *message, gpointer data)
{
    set_checks(data, message);
}

static char *on_name_report(gpointer data)
{
    ScannerPage *self = data;
    char *date = g_date_time_format(self->scanned.when, "%Y-%m-%d");
    char *name = g_strdup_printf("NetWatch %s %s", self->scanned.target, date);
    g_free(date);
    return name;
}

static void finish(ScannerPage *self, unsigned done)
{
    Job *job = g_steal_pointer(&self->job);
    gboolean stopped = atomic_load(&job->cancel) && done < self->total;
    unsigned open = job->counts[PORT_OPEN];

    if (job->error) {
        show_headline(self, 0, "Scan failed");
        gtk_label_set_text(GTK_LABEL(self->status), job->error);
        if (open == 0)
            show_empty(self, "Nothing to list.");
    } else {
        show_headline(self, open, stopped ? "Stopped" : "None open");
        /* Ports we could not probe must not pass for closed ones. */
        char *failed = job->counts[PORT_FAILED] > 0
            ? g_strdup_printf(", %'u could not be tested", job->counts[PORT_FAILED])
            : g_strdup("");
        set_text(self->status, "%s · %s%'u of %'u ports checked%s", job->address,
                 stopped ? "stopped, " : "", done, self->total, failed);
        g_free(failed);
        if (open == 0)
            show_empty(self, stopped ? "No open ports were found before the scan stopped."
                                     : "No port in this range accepted a connection.");
    }
    if (!job->error)
        remember_scan(self, job, stopped);
    /* After the scan, so that these connections don't slow it down or show up
     * among the packets that decided each port's result. */
    if (!job->error && !stopped)
        check_open_ports(self, job);
    job_free(job);
    set_running(self, FALSE);
    if (self->announced)
        g_signal_emit(self, signals[SCAN_FINISHED], 0);
    if (self->next_target) {
        char *next = g_steal_pointer(&self->next_target);
        scanner_page_scan(self, next);
        g_free(next);
    }
}

static void add_open_ports(ScannerPage *self, const GArray *found)
{
    GPtrArray *rows = g_ptr_array_new_with_free_func(g_object_unref);
    for (guint i = 0; i < found->len; i++) {
        const OpenPort *open = &g_array_index(found, OpenPort, i);
        PortRow *row = g_object_new(PORT_TYPE_ROW, NULL);
        row->port = open->port;
        row->latency_ms = open->latency_ms;
        scan_service_name(open->port, row->usual, sizeof row->usual);
        g_ptr_array_add(rows, row);
    }
    g_list_store_splice(self->rows, g_list_model_get_n_items(G_LIST_MODEL(self->rows)), 0,
                        rows->pdata, rows->len);
    g_ptr_array_unref(rows);
    gtk_stack_set_visible_child_name(GTK_STACK(self->results), "table");
}

static gboolean refresh(gpointer data)
{
    ScannerPage *self = data;
    Job *job = self->job;
    unsigned counts[PORT_FAILED + 1];
    char address[NI_MAXHOST];

    g_mutex_lock(&job->lock);
    GArray *found = job->found;
    job->found = g_array_new(FALSE, FALSE, sizeof(OpenPort));
    memcpy(counts, job->counts, sizeof counts);
    memcpy(address, job->address, sizeof address);
    port_map_update(PORT_MAP(self->map), job->states);
    gboolean finished = job->finished;
    g_mutex_unlock(&job->lock);

    if (address[0] && !self->announced) {
        self->announced = TRUE;
        g_signal_emit(self, signals[SCAN_STARTED], 0, address,
                      (guint)job->config.first_port, (guint)job->config.last_port);
        job_allow_scan(job);
    }
    if (found->len > 0)
        add_open_ports(self, found);
    g_array_unref(found);

    unsigned done = 0;
    for (int i = 0; i <= PORT_FAILED; i++)
        done += counts[i];
    set_text(self->stat_open, "%'u", counts[PORT_OPEN]);
    set_text(self->stat_closed, "%'u", counts[PORT_CLOSED]);
    set_text(self->stat_filtered, "%'u", counts[PORT_FILTERED]);
    set_text(self->stat_time, "%.1f s",
             (g_get_monotonic_time() - self->started_us) / 1e6);

    if (finished) {
        self->refresh_id = 0;
        finish(self, done);
        return G_SOURCE_REMOVE;
    }
    show_headline(self, counts[PORT_OPEN], "Scanning");
    if (address[0] && !atomic_load(&job->cancel))
        set_text(self->status, "%s · %'u of %'u ports checked", address, done, self->total);
    return G_SOURCE_CONTINUE;
}

static void start(ScannerPage *self)
{
    char *host = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(self->target))));
    guint16 first, last;

    if (host[0] == '\0') {
        show_ready(self);
        gtk_label_set_text(GTK_LABEL(self->status), "Enter an IP address or hostname first.");
        gtk_widget_grab_focus(self->target);
        g_free(host);
        return;
    }

    /* Takes in a number that was typed but not confirmed with Enter. */
    gtk_spin_button_update(GTK_SPIN_BUTTON(self->first));
    gtk_spin_button_update(GTK_SPIN_BUTTON(self->last));
    gtk_spin_button_update(GTK_SPIN_BUTTON(self->timeout));
    get_range(self, &first, &last);
    show_ready(self);
    show_headline(self, 0, "Scanning");
    gtk_label_set_text(GTK_LABEL(self->status), "Looking up the target…");
    self->total = last - first + 1;
    self->announced = FALSE;
    self->started_us = g_get_monotonic_time();
    set_running(self, TRUE);
    self->job = job_start(host, first, last,
                          gtk_spin_button_get_value_as_int(GTK_SPIN_BUTTON(self->timeout)));
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
    g_free(host);
}

void scanner_page_scan(ScannerPage *self, const char *address)
{
    if (!self->job) {
        gtk_editable_set_text(GTK_EDITABLE(self->target), address);
        start(self);
        return;
    }
    char *next = g_strdup(address);
    g_free(self->next_target);
    self->next_target = next;
    atomic_store(&self->job->cancel, true);
}

static void on_button(ScannerPage *self)
{
    if (!self->job) {
        start(self);
        return;
    }
    atomic_store(&self->job->cancel, true);
    gtk_widget_set_sensitive(self->button, FALSE);
    gtk_label_set_text(GTK_LABEL(self->status), "Stopping…");
}

static void on_target_activated(ScannerPage *self)
{
    if (!self->job)
        start(self);
}

static void on_range_toggled(GtkToggleButton *button, ScannerPage *self)
{
    if (!gtk_toggle_button_get_active(button))
        return; /* the button that turns on reports the change */
    gtk_revealer_set_reveal_child(GTK_REVEALER(self->custom),
                                  GTK_WIDGET(button) == self->ranges[RANGE_CUSTOM]);
    show_ready(self);
}

/* Keeps first <= last by moving the other end along. */
static void on_custom_changed(GtkSpinButton *changed, ScannerPage *self)
{
    GtkSpinButton *first = GTK_SPIN_BUTTON(self->first), *last = GTK_SPIN_BUTTON(self->last);
    if (gtk_spin_button_get_value(first) > gtk_spin_button_get_value(last)) {
        /* Runs this handler again for the other end. */
        gtk_spin_button_set_value(changed == first ? last : first,
                                  gtk_spin_button_get_value(changed));
        return;
    }
    show_ready(self);
}

/* ---- Results table ---- */

static void port_text(gpointer item, char *text, gsize size)
{
    g_snprintf(text, size, "%u", PORT_ROW(item)->port);
}

/* The program if it was identified, else the usual one for this number. */
static void service_text(gpointer item, char *text, gsize size)
{
    PortRow *row = item;
    text[0] = '\0';
    if (row->check)
        service_describe(&row->check->service, text, size);
    if (!text[0])
        g_snprintf(text, size, "%s%s", row->usual[0] ? row->usual : "unknown",
                   row->usual[0] ? "?" : "");
}

static const char *service_color(gpointer item)
{
    PortRow *row = item;
    return row->check && row->check->service.protocol[0] ? NULL : "dim-label";
}

static void flaws_text(gpointer item, char *text, gsize size)
{
    PortRow *row = item;
    if (!row->check) {
        g_strlcpy(text, row->checking ? "Checking…" : "–", size);
        return;
    }
    size_t count = flaws_unconditional(&row->check->flaws);
    switch (row->check->state) {
    case CHECK_LOOKING_UP: g_strlcpy(text, "Looking up…", size); break;
    case CHECK_NO_VERSION: g_strlcpy(text, "Can't tell", size); break;
    case CHECK_FAILED: g_strlcpy(text, "Lookup failed", size); break;
    case CHECK_DONE:
        if (count > 0)
            g_snprintf(text, size, "%zu · %s", count,
                       severity_name(flaws_worst(&row->check->flaws)));
        else
            g_strlcpy(text, row->check->flaws.count > 0 ? "Some setups" : "None known", size);
    }
}

static const char *flaws_color(gpointer item)
{
    PortRow *row = item;
    if (!row->check || flaws_unconditional(&row->check->flaws) == 0)
        return "dim-label";
    return flaw_view_severity_class(flaws_worst(&row->check->flaws));
}

static void latency_text(gpointer item, char *text, gsize size)
{
    g_snprintf(text, size, "%.2f ms", PORT_ROW(item)->latency_ms);
}

static int compare_ports(gconstpointer a, gconstpointer b, gpointer data)
{
    (void)data;
    return (int)((const PortRow *)a)->port - (int)((const PortRow *)b)->port;
}

static int compare_services(gconstpointer a, gconstpointer b, gpointer data)
{
    char x[80], y[80];
    (void)data;
    service_text((gpointer)a, x, sizeof x);
    service_text((gpointer)b, y, sizeof y);
    return g_ascii_strcasecmp(x, y);
}

/* The worst severity first, then the number of flaws. */
static int compare_flaws(gconstpointer a, gconstpointer b, gpointer data)
{
    const PortCheck *x = ((const PortRow *)a)->check, *y = ((const PortRow *)b)->check;
    (void)data;
    int worst_x = x ? (int)flaws_worst(&x->flaws) : -1;
    int worst_y = y ? (int)flaws_worst(&y->flaws) : -1;
    if (worst_x != worst_y)
        return worst_y - worst_x;
    size_t n_x = x ? flaws_unconditional(&x->flaws) : 0;
    size_t n_y = y ? flaws_unconditional(&y->flaws) : 0;
    return (n_x < n_y) - (n_x > n_y);
}

static int compare_latency(gconstpointer a, gconstpointer b, gpointer data)
{
    (void)data;
    double x = ((const PortRow *)a)->latency_ms, y = ((const PortRow *)b)->latency_ms;
    return (x > y) - (x < y);
}

static GtkColumnViewColumn *add_column(GtkColumnView *view, const TableColumn *column,
                                       GCompareDataFunc compare)
{
    GtkColumnViewColumn *result = table_add_column(view, column);
    GtkSorter *sorter = GTK_SORTER(gtk_custom_sorter_new(compare, NULL, NULL));
    gtk_column_view_column_set_sorter(result, sorter);
    g_object_unref(sorter);
    return result;
}

static void on_row_activated(GtkColumnView *view, guint position, ScannerPage *self)
{
    g_clear_object(&self->shown);
    self->shown =
        g_list_model_get_item(G_LIST_MODEL(gtk_column_view_get_model(view)), position);
    show_details(self);
    gtk_stack_set_visible_child_name(GTK_STACK(self->panels), "details");
}

static GtkWidget *build_table(ScannerPage *self)
{
    static const TableColumn PORT = { "Port", port_text, NULL, "port", FALSE };
    static const TableColumn SERVICE = { "Service", service_text, service_color, NULL, TRUE };
    static const TableColumn FLAWS = { "Known flaws", flaws_text, flaws_color, NULL, FALSE };
    static const TableColumn LATENCY = { "Latency", latency_text, NULL, "latency", FALSE };

    GtkWidget *view = gtk_column_view_new(NULL);
    self->table = view;
    GtkColumnView *cv = GTK_COLUMN_VIEW(view);
    gtk_widget_add_css_class(view, "results");
    GtkSortListModel *sorted = gtk_sort_list_model_new(
        g_object_ref(G_LIST_MODEL(self->rows)),
        g_object_ref(gtk_column_view_get_sorter(cv)));
    GtkSelectionModel *selection =
        GTK_SELECTION_MODEL(gtk_no_selection_new(G_LIST_MODEL(sorted)));
    gtk_column_view_set_model(cv, selection);
    g_object_unref(selection);

    GtkColumnViewColumn *port = add_column(cv, &PORT, compare_ports);
    add_column(cv, &SERVICE, compare_services);
    add_column(cv, &FLAWS, compare_flaws);
    self->latency = add_column(cv, &LATENCY, compare_latency);
    gtk_column_view_set_single_click_activate(cv, TRUE);
    g_signal_connect(view, "activate", G_CALLBACK(on_row_activated), self);
    gtk_column_view_sort_by_column(cv, port, GTK_SORT_ASCENDING);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    return scroll;
}

/* ---- Layout ---- */

static GtkWidget *box_new(GtkOrientation orientation, int spacing, const char *css_class)
{
    GtkWidget *box = gtk_box_new(orientation, spacing);
    if (css_class)
        gtk_widget_add_css_class(box, css_class);
    return box;
}

static GtkWidget *label_new(const char *text, const char *css_class)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    if (css_class)
        gtk_widget_add_css_class(label, css_class);
    return label;
}

static GtkWidget *add_number(GtkWidget *box, const char *name, double min, double max,
                             double step, double value)
{
    GtkWidget *field = box_new(GTK_ORIENTATION_HORIZONTAL, 8, NULL);
    GtkWidget *label = label_new(name, NULL);
    GtkWidget *spin = gtk_spin_button_new_with_range(min, max, step);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(spin), value);
    gtk_accessible_update_relation(GTK_ACCESSIBLE(spin), GTK_ACCESSIBLE_RELATION_LABELLED_BY,
                                   label, NULL, -1);
    gtk_box_append(GTK_BOX(field), label);
    gtk_box_append(GTK_BOX(field), spin);
    gtk_box_append(GTK_BOX(box), field);
    return spin;
}

static GtkWidget *build_command_bar(ScannerPage *self)
{
    const char *names[N_RANGES] = { "Common", "All ports", "Custom" };
    const char *hints[N_RANGES] = { "Ports 1 to 1024", "Ports 1 to 65535",
                                    "Choose the first and last port" };

    self->bar = box_new(GTK_ORIENTATION_HORIZONTAL, 10, "command-bar");

    self->target = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(self->target), "IP address or hostname");
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->target),
                                   GTK_ACCESSIBLE_PROPERTY_LABEL, "IP address or hostname", -1);
    gtk_editable_set_text(GTK_EDITABLE(self->target), "127.0.0.1");
    gtk_widget_set_hexpand(self->target, TRUE);
    g_signal_connect_swapped(self->target, "activate", G_CALLBACK(on_target_activated), self);

    self->segments = box_new(GTK_ORIENTATION_HORIZONTAL, 0, "segments");
    for (int i = 0; i < N_RANGES; i++) {
        GtkWidget *button = gtk_toggle_button_new_with_label(names[i]);
        gtk_widget_set_tooltip_text(button, hints[i]);
        gtk_widget_set_hexpand(button, TRUE);
        if (i > 0)
            gtk_toggle_button_set_group(GTK_TOGGLE_BUTTON(button),
                                        GTK_TOGGLE_BUTTON(self->ranges[0]));
        self->ranges[i] = button;
        gtk_box_append(GTK_BOX(self->segments), button);
    }
    gtk_widget_set_hexpand(self->segments, FALSE);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(self->ranges[RANGE_COMMON]), TRUE);

    GtkWidget *settings = box_new(GTK_ORIENTATION_VERTICAL, 8, NULL);
    self->timeout = add_number(settings, "Timeout per port (ms)", 100, 10000, 100,
                               SCAN_DEFAULT_TIMEOUT_MS);
    GtkWidget *check = box_new(GTK_ORIENTATION_HORIZONTAL, 8, NULL);
    GtkWidget *check_label = label_new("Check for known flaws", NULL);
    self->check_flaws = gtk_switch_new();
    gtk_switch_set_active(GTK_SWITCH(self->check_flaws), TRUE);
    gtk_widget_set_hexpand(check_label, TRUE);
    gtk_accessible_update_relation(GTK_ACCESSIBLE(self->check_flaws),
                                   GTK_ACCESSIBLE_RELATION_LABELLED_BY, check_label, NULL, -1);
    gtk_box_append(GTK_BOX(check), check_label);
    gtk_box_append(GTK_BOX(check), self->check_flaws);
    gtk_box_append(GTK_BOX(settings), check);
    GtkWidget *hint = label_new("Asks each open port what it runs, then looks the version up in "
                                "the US National Vulnerability Database. Only program names and "
                                "versions are sent there. " NVD_NOTICE, "caption");
    gtk_widget_add_css_class(hint, "dim-label");
    gtk_label_set_wrap(GTK_LABEL(hint), TRUE);
    gtk_label_set_max_width_chars(GTK_LABEL(hint), 40);
    gtk_box_append(GTK_BOX(settings), hint);
    GtkWidget *popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(popover), settings);
    self->options = gtk_menu_button_new();
    gtk_menu_button_set_icon_name(GTK_MENU_BUTTON(self->options), "emblem-system-symbolic");
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(self->options), popover);
    gtk_widget_add_css_class(gtk_widget_get_first_child(self->options), "options");
    gtk_widget_add_css_class(self->options, "flat");
    gtk_widget_set_tooltip_text(self->options, "Scan options");

    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    gtk_widget_set_hexpand(self->button, FALSE);
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(on_button), self);

    GtkWidget *actions = box_new(GTK_ORIENTATION_HORIZONTAL, 10, NULL);
    gtk_box_append(GTK_BOX(actions), self->segments);
    gtk_box_append(GTK_BOX(actions), self->options);
    gtk_box_append(GTK_BOX(self->bar), self->target);
    gtk_box_append(GTK_BOX(self->bar), actions);
    gtk_box_append(GTK_BOX(self->bar), self->button);

    GtkWidget *range = box_new(GTK_ORIENTATION_HORIZONTAL, 18, NULL);
    gtk_widget_set_halign(range, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_top(range, 12);
    self->first = add_number(range, "From", 1, 65535, 1, 1);
    self->last = add_number(range, "to", 1, 65535, 1, 1024);
    self->custom = gtk_revealer_new();
    gtk_revealer_set_child(GTK_REVEALER(self->custom), range);

    GtkWidget *top = box_new(GTK_ORIENTATION_VERTICAL, 0, NULL);
    gtk_box_append(GTK_BOX(top), self->bar);
    gtk_box_append(GTK_BOX(top), self->custom);
    return top;
}

static GtkWidget *add_stat(GtkWidget *flow, const char *name, const char *swatch)
{
    GtkWidget *stat = box_new(GTK_ORIENTATION_HORIZONTAL, 6, NULL);
    if (swatch) {
        GtkWidget *mark = box_new(GTK_ORIENTATION_HORIZONTAL, 0, "swatch");
        gtk_widget_add_css_class(mark, swatch);
        gtk_widget_set_valign(mark, GTK_ALIGN_CENTER);
        gtk_box_append(GTK_BOX(stat), mark);
    }
    GtkWidget *value = label_new("–", "count");
    gtk_box_append(GTK_BOX(stat), label_new(name, NULL));
    gtk_box_append(GTK_BOX(stat), value);
    gtk_flow_box_append(GTK_FLOW_BOX(flow), stat);
    gtk_widget_set_focusable(gtk_widget_get_parent(stat), FALSE);
    return value;
}

static GtkWidget *build_map_panel(ScannerPage *self)
{
    self->map_panel = box_new(GTK_ORIENTATION_VERTICAL, 4, "panel");

    self->headline = label_new("", "headline");
    self->status = label_new("", "dim-label");
    gtk_label_set_wrap(GTK_LABEL(self->status), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(self->status), PANGO_WRAP_WORD_CHAR);

    self->map = port_map_new();
    gtk_widget_set_vexpand(self->map, TRUE);
    gtk_widget_set_hexpand(self->map, TRUE);
    gtk_widget_set_margin_top(self->map, 14);
    gtk_widget_set_margin_bottom(self->map, 14);
    gtk_widget_set_size_request(self->map, -1, 240);

    GtkWidget *legend = gtk_flow_box_new(); /* wraps when narrow */
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(legend), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(legend), 3);
    gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(legend), 14);
    self->stat_open = add_stat(legend, "Open", "open");
    self->stat_closed = add_stat(legend, "Closed", "closed");
    self->stat_filtered = add_stat(legend, "Filtered", "filtered");
    self->stat_time = label_new("–", "stat-value");

    GtkWidget *top = box_new(GTK_ORIENTATION_HORIZONTAL, 10, NULL);
    gtk_widget_set_hexpand(self->headline, TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(self->headline), PANGO_ELLIPSIZE_END);
    gtk_box_append(GTK_BOX(top), self->headline);
    gtk_box_append(GTK_BOX(top), self->stat_time);

    gtk_box_append(GTK_BOX(self->map_panel), top);
    gtk_box_append(GTK_BOX(self->map_panel), self->status);
    gtk_box_append(GTK_BOX(self->map_panel), self->map);
    gtk_box_append(GTK_BOX(self->map_panel), legend);
    return self->map_panel;
}

static GtkWidget *build_results_panel(ScannerPage *self)
{
    GtkWidget *list = box_new(GTK_ORIENTATION_VERTICAL, 10, NULL);

    self->empty = gtk_label_new(NULL);
    gtk_label_set_wrap(GTK_LABEL(self->empty), TRUE);
    gtk_label_set_xalign(GTK_LABEL(self->empty), 0);
    gtk_label_set_yalign(GTK_LABEL(self->empty), 0);
    gtk_widget_add_css_class(self->empty, "dim-label");

    self->results = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->results), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->results), build_table(self), "table");
    gtk_widget_set_vexpand(self->results, TRUE);
    gtk_widget_set_size_request(self->results, -1, 260);

    GtkWidget *note = label_new("Only scan systems you own or have permission to test.",
                                "caption");
    gtk_widget_add_css_class(note, "dim-label");
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);

    self->checks = label_new("", "dim-label");
    gtk_label_set_wrap(GTK_LABEL(self->checks), TRUE);

    GtkWidget *heading = box_new(GTK_ORIENTATION_HORIZONTAL, 10, NULL);
    GtkWidget *title = label_new("Open ports", "panel-title");
    gtk_widget_set_hexpand(title, TRUE);
    self->report = report_button_new(on_make_report, on_name_report, on_report_saved, self);
    gtk_box_append(GTK_BOX(heading), title);
    gtk_box_append(GTK_BOX(heading), self->report);
    gtk_box_append(GTK_BOX(list), heading);
    gtk_box_append(GTK_BOX(list), self->checks);
    gtk_box_append(GTK_BOX(list), self->results);
    gtk_box_append(GTK_BOX(list), note);

    GtkWidget *top = box_new(GTK_ORIENTATION_HORIZONTAL, 6, NULL);
    GtkWidget *back = gtk_button_new_from_icon_name("go-previous-symbolic");
    gtk_widget_add_css_class(back, "flat");
    gtk_widget_set_tooltip_text(back, "Back to the open ports");
    g_signal_connect_swapped(back, "clicked", G_CALLBACK(show_list), self);
    self->details_title = label_new("", "panel-title");
    gtk_box_append(GTK_BOX(top), back);
    gtk_box_append(GTK_BOX(top), self->details_title);
    self->details = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(self->details), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(self->details, TRUE);
    gtk_widget_set_size_request(self->details, -1, 360);
    GtkWidget *port = box_new(GTK_ORIENTATION_VERTICAL, 10, NULL);
    gtk_box_append(GTK_BOX(port), top);
    gtk_box_append(GTK_BOX(port), self->details);

    self->panels = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(self->panels),
                                  GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    gtk_stack_add_named(GTK_STACK(self->panels), list, "list");
    gtk_stack_add_named(GTK_STACK(self->panels), port, "details");
    self->results_panel = box_new(GTK_ORIENTATION_VERTICAL, 0, "panel");
    gtk_box_append(GTK_BOX(self->results_panel), self->panels);
    return self->results_panel;
}

void scanner_page_set_narrow(ScannerPage *self, gboolean narrow)
{
    GtkOrientation direction = narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL;
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->bar), direction);
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->body), direction);
    gtk_widget_set_hexpand(self->segments, narrow);
    if (narrow)
        gtk_widget_add_css_class(GTK_WIDGET(self), "narrow");
    else
        gtk_widget_remove_css_class(GTK_WIDGET(self), "narrow");
    gtk_widget_set_size_request(self->results_panel, narrow ? -1 : 460, -1);
    gtk_column_view_column_set_visible(self->latency, !narrow); /* also in the details */
}

static void scanner_page_dispose(GObject *object)
{
    ScannerPage *self = SCANNER_PAGE(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_pointer(&self->job, job_free);
    g_clear_pointer(&self->checker, checker_cancel);
    g_clear_object(&self->shown);
    g_clear_object(&self->rows);
    g_clear_pointer(&self->next_target, g_free);
    forget_scan(self);
    G_OBJECT_CLASS(scanner_page_parent_class)->dispose(object);
}

static void scanner_page_class_init(ScannerPageClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = scanner_page_dispose;
    signals[SCAN_STARTED] =
        g_signal_new("scan-started", SCANNER_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                     NULL, G_TYPE_NONE, 3, G_TYPE_STRING, G_TYPE_UINT, G_TYPE_UINT);
    signals[PORTS_ASKED] =
        g_signal_new("ports-asked", SCANNER_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                     NULL, G_TYPE_NONE, 0);
    signals[SCAN_FINISHED] =
        g_signal_new("scan-finished", SCANNER_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                     NULL, G_TYPE_NONE, 0);
}

static void scanner_page_init(ScannerPage *self)
{
    self->rows = g_list_store_new(PORT_TYPE_ROW);

    self->body = box_new(GTK_ORIENTATION_HORIZONTAL, 14, NULL);
    GtkWidget *content = box_new(GTK_ORIENTATION_VERTICAL, 14, NULL);
    gtk_widget_set_margin_top(content, 4);
    gtk_widget_set_margin_bottom(content, 16);
    gtk_widget_set_margin_start(content, 16);
    gtk_widget_set_margin_end(content, 16);
    gtk_box_append(GTK_BOX(content), build_command_bar(self));
    gtk_box_append(GTK_BOX(self->body), build_map_panel(self));
    gtk_box_append(GTK_BOX(self->body), build_results_panel(self));
    gtk_box_append(GTK_BOX(content), self->body);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), content);
    adw_bin_set_child(ADW_BIN(self), scroll);

    /* Connected last: these handlers use widgets built above. */
    for (int i = 0; i < N_RANGES; i++)
        g_signal_connect(self->ranges[i], "toggled", G_CALLBACK(on_range_toggled), self);
    g_signal_connect(self->first, "value-changed", G_CALLBACK(on_custom_changed), self);
    g_signal_connect(self->last, "value-changed", G_CALLBACK(on_custom_changed), self);

    set_running(self, FALSE);
    show_ready(self);
    scanner_page_set_narrow(self, FALSE);
}

GtkWidget *scanner_page_new(void)
{
    return g_object_new(SCANNER_TYPE_PAGE, NULL);
}
