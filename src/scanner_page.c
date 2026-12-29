#include "scanner_page.h"

#include "port_map.h"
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

/* Puts the page back to "nothing scanned yet" for the chosen range. */
static void show_ready(ScannerPage *self)
{
    guint16 first, last;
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
    job_free(job);
    set_running(self, FALSE);
    if (self->announced)
        g_signal_emit(self, signals[SCAN_FINISHED], 0);
}

static void add_open_ports(ScannerPage *self, const GArray *found)
{
    GPtrArray *rows = g_ptr_array_new_with_free_func(g_object_unref);
    for (guint i = 0; i < found->len; i++) {
        const OpenPort *open = &g_array_index(found, OpenPort, i);
        PortRow *row = g_object_new(PORT_TYPE_ROW, NULL);
        row->port = open->port;
        row->latency_ms = open->latency_ms;
        scan_service_name(open->port, row->service, sizeof row->service);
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

typedef enum { COL_PORT, COL_SERVICE, COL_LATENCY } Column;

static void on_cell_setup(GtkSignalListItemFactory *f, GtkListItem *item, gpointer col)
{
    (void)f;
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_margin_top(label, 4);
    gtk_widget_set_margin_bottom(label, 4);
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
    gtk_widget_add_css_class(view, "results");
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
    self->results_panel = box_new(GTK_ORIENTATION_VERTICAL, 10, "panel");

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

    gtk_box_append(GTK_BOX(self->results_panel), label_new("Open ports", "panel-title"));
    gtk_box_append(GTK_BOX(self->results_panel), self->results);
    gtk_box_append(GTK_BOX(self->results_panel), note);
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
    gtk_widget_set_size_request(self->results_panel, narrow ? -1 : 370, -1);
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
