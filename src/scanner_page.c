#include "scanner_page.h"

#include "scanner.h"

#include <errno.h>
#include <netdb.h>
#include <string.h>

/* How often the window picks up results from the scan thread. */
#define REFRESH_MS 50

/* ---- One row of the results table ---- */

#define PORT_TYPE_ROW (port_row_get_type())
G_DECLARE_FINAL_TYPE(PortRow, port_row, PORT, ROW, GObject)

struct _PortRow {
    GObject parent;
    guint16 port;
    double latency_ms;
    char service[64];
};
G_DEFINE_FINAL_TYPE(PortRow, port_row, G_TYPE_OBJECT)
static void port_row_class_init(PortRowClass *klass) { (void)klass; }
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
    char address[NI_MAXHOST];
    gboolean finished;
    char *error;
} Job;

static void job_on_result(uint16_t port, PortState state, double latency_ms, void *user)
{
    Job *job = user;
    g_mutex_lock(&job->lock);
    job->counts[state]++;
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

enum { RANGE_COMMON, RANGE_ALL, RANGE_CUSTOM };

struct _ScannerPage {
    AdwBin parent;

    GtkWidget *layout, *form_side;
    GtkWidget *target, *range, *first, *last, *timeout;
    GtkWidget *button;
    GtkWidget *status, *progress;
    GtkWidget *stat_open, *stat_closed, *stat_filtered, *stat_time;
    GtkWidget *results, *empty;
    GListStore *rows;

    Job *job;
    guint refresh_id;
    gint64 started_us;
    guint total;
    gboolean announced; /* "scan-started" was emitted for this job */
};
G_DEFINE_FINAL_TYPE(ScannerPage, scanner_page, ADW_TYPE_BIN)

enum { SCAN_STARTED, SCAN_FINISHED, N_SIGNALS };
static guint signals[N_SIGNALS];

static void set_number(GtkWidget *label, unsigned value)
{
    char *text = g_strdup_printf("%u", value);
    gtk_label_set_text(GTK_LABEL(label), text);
    g_free(text);
}

static void show_empty(ScannerPage *self, const char *icon, const char *title,
                       const char *text)
{
    AdwStatusPage *page = ADW_STATUS_PAGE(self->empty);
    /* The description is markup, and it can contain what the user typed. */
    char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_icon_name(page, icon);
    adw_status_page_set_title(page, title);
    adw_status_page_set_description(page, escaped);
    g_free(escaped);
    gtk_stack_set_visible_child_name(GTK_STACK(self->results), "empty");
}

static void set_running(ScannerPage *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Start scan");
    gtk_widget_remove_css_class(self->button,
                                running ? "suggested-action" : "destructive-action");
    gtk_widget_add_css_class(self->button,
                             running ? "destructive-action" : "suggested-action");
    gtk_widget_set_sensitive(self->button, TRUE);
    gtk_widget_set_sensitive(self->form_side, !running);
}

static void finish(ScannerPage *self, unsigned done)
{
    Job *job = g_steal_pointer(&self->job);
    gboolean stopped = atomic_load(&job->cancel) && done < self->total;
    guint open = g_list_model_get_n_items(G_LIST_MODEL(self->rows));

    if (job->error) {
        gtk_label_set_text(GTK_LABEL(self->status), "Scan failed");
        show_empty(self, "dialog-warning-symbolic", "Scan failed", job->error);
    } else {
        char *text = g_strdup_printf("%s %s · %u of %u ports checked",
                                     stopped ? "Stopped" : "Finished", job->address,
                                     done, self->total);
        /* Ports we could not probe must not pass for closed ones. */
        if (job->counts[PORT_FAILED] > 0) {
            char *more = g_strdup_printf("%s, %u could not be tested", text,
                                         job->counts[PORT_FAILED]);
            g_free(text);
            text = more;
        }
        gtk_label_set_text(GTK_LABEL(self->status), text);
        g_free(text);
        if (open == 0)
            show_empty(self, "security-high-symbolic",
                       stopped ? "Scan stopped" : "No open ports",
                       stopped ? "No open ports were found before it stopped."
                               : "Nothing in this range accepted a connection.");
    }
    gtk_widget_set_visible(self->progress, FALSE);
    job_free(job);
    set_running(self, FALSE);
    if (self->announced)
        g_signal_emit(self, signals[SCAN_FINISHED], 0);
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
    gboolean finished = job->finished;
    g_mutex_unlock(&job->lock);

    if (address[0] && !self->announced) {
        self->announced = TRUE;
        g_signal_emit(self, signals[SCAN_STARTED], 0, address,
                      (guint)job->config.first_port, (guint)job->config.last_port);
        job_allow_scan(job);
    }

    if (found->len > 0) {
        GPtrArray *rows = g_ptr_array_new_with_free_func(g_object_unref);
        for (guint i = 0; i < found->len; i++) {
            OpenPort *open = &g_array_index(found, OpenPort, i);
            PortRow *row = g_object_new(PORT_TYPE_ROW, NULL);
            row->port = open->port;
            row->latency_ms = open->latency_ms;
            scan_service_name(open->port, row->service, sizeof row->service);
            g_ptr_array_add(rows, row);
        }
        g_list_store_splice(self->rows,
                            g_list_model_get_n_items(G_LIST_MODEL(self->rows)), 0,
                            rows->pdata, rows->len);
        g_ptr_array_unref(rows);
        gtk_stack_set_visible_child_name(GTK_STACK(self->results), "table");
    }
    g_array_unref(found);

    unsigned done = 0;
    for (int i = 0; i <= PORT_FAILED; i++)
        done += counts[i];
    set_number(self->stat_open, counts[PORT_OPEN]);
    set_number(self->stat_closed, counts[PORT_CLOSED]);
    set_number(self->stat_filtered, counts[PORT_FILTERED]);
    char *elapsed = g_strdup_printf("%.1f s",
                                    (g_get_monotonic_time() - self->started_us) / 1e6);
    gtk_label_set_text(GTK_LABEL(self->stat_time), elapsed);
    g_free(elapsed);
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(self->progress),
                                  (double)done / self->total);

    if (finished) {
        self->refresh_id = 0;
        finish(self, done);
        return G_SOURCE_REMOVE;
    }
    if (address[0] && !atomic_load(&job->cancel)) {
        char *text = g_strdup_printf("Scanning %s · %u of %u ports", address, done,
                                     self->total);
        gtk_label_set_text(GTK_LABEL(self->status), text);
        g_free(text);
    }
    return G_SOURCE_CONTINUE;
}

static void start(ScannerPage *self)
{
    char *host = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(self->target))));
    guint16 first = 1, last = 1024;

    switch (adw_combo_row_get_selected(ADW_COMBO_ROW(self->range))) {
    case RANGE_ALL:
        last = 65535;
        break;
    case RANGE_CUSTOM:
        first = adw_spin_row_get_value(ADW_SPIN_ROW(self->first));
        last = adw_spin_row_get_value(ADW_SPIN_ROW(self->last));
        break;
    }

    if (host[0] == '\0') {
        gtk_widget_add_css_class(self->target, "error");
        gtk_widget_grab_focus(self->target);
        g_free(host);
        return;
    }

    g_list_store_remove_all(self->rows);
    self->total = last - first + 1;
    self->announced = FALSE;
    self->started_us = g_get_monotonic_time();
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(self->progress), 0);
    gtk_widget_set_visible(self->progress, TRUE);
    gtk_label_set_text(GTK_LABEL(self->status), "Looking up the target…");
    show_empty(self, "system-search-symbolic", "Scanning",
               "Open ports appear here as they are found.");
    set_running(self, TRUE);
    self->job = job_start(host, first, last,
                          (int)adw_spin_row_get_value(ADW_SPIN_ROW(self->timeout)));
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
    g_free(host);
}

static void on_button(GtkButton *button, ScannerPage *self)
{
    (void)button;
    if (!self->job) {
        start(self);
        return;
    }
    atomic_store(&self->job->cancel, true);
    gtk_widget_set_sensitive(self->button, FALSE);
    gtk_label_set_text(GTK_LABEL(self->status), "Stopping…");
}

static void on_target_activated(AdwEntryRow *row, ScannerPage *self)
{
    (void)row;
    if (!self->job)
        start(self);
}

static void on_target_changed(GtkEditable *editable, ScannerPage *self)
{
    (void)self;
    gtk_widget_remove_css_class(GTK_WIDGET(editable), "error");
}

static void on_range_changed(ScannerPage *self)
{
    gboolean custom =
        adw_combo_row_get_selected(ADW_COMBO_ROW(self->range)) == RANGE_CUSTOM;
    gtk_widget_set_visible(self->first, custom);
    gtk_widget_set_visible(self->last, custom);
}

/* Keeps first <= last by moving the other end along. */
static void on_first_changed(ScannerPage *self)
{
    double first = adw_spin_row_get_value(ADW_SPIN_ROW(self->first));
    if (adw_spin_row_get_value(ADW_SPIN_ROW(self->last)) < first)
        adw_spin_row_set_value(ADW_SPIN_ROW(self->last), first);
}

static void on_last_changed(ScannerPage *self)
{
    double last = adw_spin_row_get_value(ADW_SPIN_ROW(self->last));
    if (adw_spin_row_get_value(ADW_SPIN_ROW(self->first)) > last)
        adw_spin_row_set_value(ADW_SPIN_ROW(self->first), last);
}

/* ---- Results table ---- */

typedef enum { COL_PORT, COL_SERVICE, COL_LATENCY } Column;

static void on_cell_setup(GtkSignalListItemFactory *f, GtkListItem *item, gpointer col)
{
    (void)f;
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_margin_top(label, 6);
    gtk_widget_set_margin_bottom(label, 6);
    if (GPOINTER_TO_INT(col) == COL_PORT)
        gtk_widget_add_css_class(label, "port");
    if (GPOINTER_TO_INT(col) == COL_LATENCY)
        gtk_widget_add_css_class(label, "latency");
    gtk_list_item_set_child(item, label);
}

static void on_cell_bind(GtkSignalListItemFactory *f, GtkListItem *item, gpointer col)
{
    (void)f;
    PortRow *row = gtk_list_item_get_item(item);
    GtkWidget *label = gtk_list_item_get_child(item);
    char text[64] = "";

    gtk_widget_remove_css_class(label, "dim-label");
    switch ((Column)GPOINTER_TO_INT(col)) {
    case COL_PORT:
        g_snprintf(text, sizeof text, "%u", row->port);
        break;
    case COL_SERVICE:
        g_strlcpy(text, row->service[0] ? row->service : "unknown", sizeof text);
        if (!row->service[0])
            gtk_widget_add_css_class(label, "dim-label");
        break;
    case COL_LATENCY:
        g_snprintf(text, sizeof text, "%.2f ms", row->latency_ms);
        break;
    }
    gtk_label_set_text(GTK_LABEL(label), text);
}

static int compare_rows(gconstpointer a, gconstpointer b, gpointer col)
{
    const PortRow *x = a, *y = b;
    switch ((Column)GPOINTER_TO_INT(col)) {
    case COL_SERVICE: return g_strcmp0(x->service, y->service);
    case COL_LATENCY: return (x->latency_ms > y->latency_ms) -
                             (x->latency_ms < y->latency_ms);
    default: return (int)x->port - (int)y->port;
    }
}

static GtkColumnViewColumn *add_column(GtkColumnView *view, const char *title, Column col)
{
    GtkListItemFactory *factory = gtk_signal_list_item_factory_new();
    g_signal_connect(factory, "setup", G_CALLBACK(on_cell_setup), GINT_TO_POINTER(col));
    g_signal_connect(factory, "bind", G_CALLBACK(on_cell_bind), GINT_TO_POINTER(col));
    GtkColumnViewColumn *column = gtk_column_view_column_new(title, factory);
    GtkSorter *sorter =
        GTK_SORTER(gtk_custom_sorter_new(compare_rows, GINT_TO_POINTER(col), NULL));
    gtk_column_view_column_set_sorter(column, sorter);
    gtk_column_view_column_set_expand(column, TRUE);
    gtk_column_view_append_column(view, column);
    g_object_unref(sorter);
    g_object_unref(column); /* the view keeps it */
    return column;
}

static GtkWidget *build_table(ScannerPage *self)
{
    GtkWidget *view = gtk_column_view_new(NULL);
    GtkColumnView *cv = GTK_COLUMN_VIEW(view);
    GtkSortListModel *sorted = gtk_sort_list_model_new(
        g_object_ref(G_LIST_MODEL(self->rows)),
        g_object_ref(gtk_column_view_get_sorter(cv)));
    GtkSelectionModel *selection =
        GTK_SELECTION_MODEL(gtk_no_selection_new(G_LIST_MODEL(sorted)));
    gtk_column_view_set_model(cv, selection);
    g_object_unref(selection);

    GtkColumnViewColumn *port = add_column(cv, "Port", COL_PORT);
    add_column(cv, "Usual service", COL_SERVICE);
    add_column(cv, "Latency", COL_LATENCY);
    gtk_column_view_sort_by_column(cv, port, GTK_SORT_ASCENDING);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    return scroll;
}

/* ---- Layout ---- */

static GtkWidget *add_stat(GtkWidget *box, const char *name, const char *color)
{
    GtkWidget *cell = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    GtkWidget *value = gtk_label_new("–");
    GtkWidget *caption = gtk_label_new(name);
    gtk_widget_add_css_class(value, "stat-value");
    if (color)
        gtk_widget_add_css_class(value, color);
    gtk_widget_add_css_class(caption, "caption");
    gtk_widget_add_css_class(caption, "dim-label");
    gtk_widget_set_margin_top(cell, 10);
    gtk_widget_set_margin_bottom(cell, 10);
    gtk_box_append(GTK_BOX(cell), value);
    gtk_box_append(GTK_BOX(cell), caption);
    gtk_box_append(GTK_BOX(box), cell);
    return value;
}

static GtkWidget *build_form(ScannerPage *self)
{
    const char *ranges[] = { "Common (1–1024)", "All (1–65535)", "Custom", NULL };
    GtkWidget *side = gtk_box_new(GTK_ORIENTATION_VERTICAL, 18);
    GtkWidget *group = adw_preferences_group_new();

    self->target = adw_entry_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self->target), "IP address or hostname");
    gtk_editable_set_text(GTK_EDITABLE(self->target), "127.0.0.1");
    g_signal_connect(self->target, "entry-activated", G_CALLBACK(on_target_activated), self);
    g_signal_connect(self->target, "changed", G_CALLBACK(on_target_changed), self);

    GtkStringList *names = gtk_string_list_new(ranges);
    self->range = adw_combo_row_new();
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self->range), "Ports");
    adw_combo_row_set_model(ADW_COMBO_ROW(self->range), G_LIST_MODEL(names));
    g_object_unref(names);
    g_signal_connect_swapped(self->range, "notify::selected",
                             G_CALLBACK(on_range_changed), self);

    self->first = adw_spin_row_new_with_range(1, 65535, 1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self->first), "First port");
    adw_spin_row_set_value(ADW_SPIN_ROW(self->first), 1);
    self->last = adw_spin_row_new_with_range(1, 65535, 1);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self->last), "Last port");
    adw_spin_row_set_value(ADW_SPIN_ROW(self->last), 1024);
    g_signal_connect_swapped(self->first, "notify::value", G_CALLBACK(on_first_changed), self);
    g_signal_connect_swapped(self->last, "notify::value", G_CALLBACK(on_last_changed), self);
    on_range_changed(self);

    self->timeout = adw_spin_row_new_with_range(100, 10000, 100);
    adw_preferences_row_set_title(ADW_PREFERENCES_ROW(self->timeout), "Timeout (ms)");
    adw_spin_row_set_value(ADW_SPIN_ROW(self->timeout), SCAN_DEFAULT_TIMEOUT_MS);

    GtkWidget *rows[] = { self->target, self->range, self->first, self->last, self->timeout };
    for (guint i = 0; i < G_N_ELEMENTS(rows); i++)
        adw_preferences_group_add(ADW_PREFERENCES_GROUP(group), rows[i]);
    self->form_side = group;

    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "pill");
    g_signal_connect(self->button, "clicked", G_CALLBACK(on_button), self);

    GtkWidget *note = gtk_label_new("Only scan systems you own or have permission to test.");
    gtk_label_set_wrap(GTK_LABEL(note), TRUE);
    gtk_label_set_justify(GTK_LABEL(note), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(note, "caption");
    gtk_widget_add_css_class(note, "dim-label");

    gtk_box_append(GTK_BOX(side), group);
    gtk_box_append(GTK_BOX(side), self->button);
    gtk_box_append(GTK_BOX(side), note);
    return side;
}

static GtkWidget *build_results(ScannerPage *self)
{
    GtkWidget *side = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);

    GtkWidget *stats = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_set_homogeneous(GTK_BOX(stats), TRUE);
    gtk_widget_add_css_class(stats, "card");
    self->stat_open = add_stat(stats, "Open", "success");
    self->stat_closed = add_stat(stats, "Closed", NULL);
    self->stat_filtered = add_stat(stats, "Filtered", "warning");
    self->stat_time = add_stat(stats, "Time", NULL);

    self->status = gtk_label_new("Ready");
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");
    self->progress = gtk_progress_bar_new();
    gtk_widget_set_visible(self->progress, FALSE);

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    self->results = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->results), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->results), build_table(self), "table");
    gtk_widget_add_css_class(self->results, "card");
    gtk_widget_add_css_class(self->results, "results");
    gtk_widget_set_overflow(self->results, GTK_OVERFLOW_HIDDEN);
    gtk_widget_set_vexpand(self->results, TRUE);
    gtk_widget_set_size_request(self->results, -1, 220);

    gtk_box_append(GTK_BOX(side), stats);
    gtk_box_append(GTK_BOX(side), self->status);
    gtk_box_append(GTK_BOX(side), self->progress);
    gtk_box_append(GTK_BOX(side), self->results);
    gtk_widget_set_hexpand(side, TRUE);
    return side;
}

void scanner_page_set_narrow(ScannerPage *self, gboolean narrow)
{
    GtkWidget *form = gtk_widget_get_first_child(self->layout);
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->layout),
                                   narrow ? GTK_ORIENTATION_VERTICAL
                                          : GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_size_request(form, narrow ? -1 : 350, -1);
}

static void scanner_page_dispose(GObject *object)
{
    ScannerPage *self = SCANNER_PAGE(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_pointer(&self->job, job_free);
    g_clear_object(&self->rows);
    G_OBJECT_CLASS(scanner_page_parent_class)->dispose(object);
}

static void scanner_page_class_init(ScannerPageClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = scanner_page_dispose;
    signals[SCAN_STARTED] =
        g_signal_new("scan-started", SCANNER_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                     NULL, G_TYPE_NONE, 3, G_TYPE_STRING, G_TYPE_UINT, G_TYPE_UINT);
    signals[SCAN_FINISHED] =
        g_signal_new("scan-finished", SCANNER_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                     NULL, G_TYPE_NONE, 0);
}

static void scanner_page_init(ScannerPage *self)
{
    self->rows = g_list_store_new(PORT_TYPE_ROW);
    self->layout = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 18);
    gtk_widget_set_margin_top(self->layout, 12);
    gtk_widget_set_margin_bottom(self->layout, 18);
    gtk_widget_set_margin_start(self->layout, 18);
    gtk_widget_set_margin_end(self->layout, 18);
    gtk_box_append(GTK_BOX(self->layout), build_form(self));
    gtk_box_append(GTK_BOX(self->layout), build_results(self));

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->layout);
    adw_bin_set_child(ADW_BIN(self), scroll);

    set_running(self, FALSE);
    show_empty(self, "network-wired-symbolic", "Ready to scan",
               "Pick a target and a port range, then start the scan.");
    scanner_page_set_narrow(self, FALSE);
}

GtkWidget *scanner_page_new(void)
{
    return g_object_new(SCANNER_TYPE_PAGE, NULL);
}
