#include "scan_view.h"

#include <string.h>

#include "capture.h"
#include "scan_watch.h"
#include "table.h"

#define REFRESH_MS 100
#define LINGER_MS 300 /* the last replies may still be on their way to us */
#define LIVE_SORT_LIMIT 5000

/* ---- One port ---- */

#define STORY_TYPE_ROW (story_row_get_type())
G_DECLARE_FINAL_TYPE(StoryRow, story_row, STORY, ROW, GObject)

struct _StoryRow {
    GObject parent;
    PortStory story;
    Verdict placed; /* the result that the list is sorted by */
};
G_DEFINE_FINAL_TYPE(StoryRow, story_row, G_TYPE_OBJECT)

static guint row_changed;

static void story_row_class_init(StoryRowClass *klass)
{
    row_changed = g_signal_new("changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
                               NULL, NULL, G_TYPE_NONE, 0);
}
static void story_row_init(StoryRow *row) { (void)row; }

static void port_text(gpointer row, char *text, gsize size)
{
    g_snprintf(text, size, "%u", STORY_ROW(row)->story.port);
}
static void result_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, verdict_name(STORY_ROW(row)->story.verdict), size);
}
static void exchange_text(gpointer row, char *text, gsize size)
{
    port_story_exchange(&STORY_ROW(row)->story, text, size);
}
static void reply_text(gpointer row, char *text, gsize size)
{
    double ms = STORY_ROW(row)->story.reply_ms;
    if (ms < 0)
        g_strlcpy(text, "–", size);
    else
        g_snprintf(text, size, "%.3f ms", ms);
}

static const char *result_color(gpointer row)
{
    switch (STORY_ROW(row)->story.verdict) {
    case VERDICT_OPEN: return "result-open";
    case VERDICT_REJECTED:
    case VERDICT_SILENT: return "result-filtered";
    default: return "dim-label";
    }
}

/* Open ports first: they are what a scan is looking for. */
static int compare_result(gconstpointer a, gconstpointer b, gpointer data)
{
    static const int rank[VERDICT_COUNT] = {
        [VERDICT_OPEN] = 0, [VERDICT_REJECTED] = 1, [VERDICT_SILENT] = 2,
        [VERDICT_WAITING] = 3, [VERDICT_CLOSED] = 4,
    };
    const StoryRow *x = a, *y = b;
    (void)data;
    if (x->placed != y->placed)
        return rank[x->placed] - rank[y->placed];
    return (int)x->story.port - (int)y->story.port;
}

static int compare_port(gconstpointer a, gconstpointer b, gpointer data)
{
    (void)data;
    return (int)((const StoryRow *)a)->story.port - (int)((const StoryRow *)b)->story.port;
}

/* ---- The view ---- */

struct _ScanView {
    AdwBin parent;

    GtkWidget *stack, *empty, *status;
    GtkWidget *counts[VERDICT_COUNT];
    GtkColumnViewColumn *exchange_column, *reply_column;
    GtkSorter *result_sorter;
    GListStore *rows;
    StoryRow **row_of; /* by port number; the store owns the rows */

    Capture *capture;
    char *address;
    guint refresh_id, linger_id;

    GMutex lock; /* the capture thread also uses everything below */
    ScanWatch *watch;
    GArray *dirty; /* guint16 ports to redraw */
    guint8 *is_dirty; /* by port number */
};
G_DEFINE_FINAL_TYPE(ScanView, scan_view, ADW_TYPE_BIN)

#define PORTS 65536

/* Runs on the capture thread. A full scan sends packets faster than the window
 * could handle them one by one, so only note which ports changed. */
static void on_packet(const CapturedPacket *packet, void *user)
{
    ScanView *self = user;
    g_mutex_lock(&self->lock);
    guint16 port = scan_watch_packet(self->watch, &packet->info, packet->time);
    if (port && !self->is_dirty[port]) {
        self->is_dirty[port] = 1;
        g_array_append_val(self->dirty, port);
    }
    g_mutex_unlock(&self->lock);
}

static void show_message(ScanView *self, const char *icon, const char *title, const char *text)
{
    table_set_status(ADW_STATUS_PAGE(self->empty), icon, title, text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "empty");
}

/* Sorts the rows by their current results. In between, they keep their places, as
 * the list must not change its mind about two rows while it adds others. */
static void sort_rows(ScanView *self)
{
    for (guint port = 1; port < PORTS; port++)
        if (self->row_of[port])
            self->row_of[port]->placed = self->row_of[port]->story.verdict;
    gtk_sorter_changed(self->result_sorter, GTK_SORTER_CHANGE_DIFFERENT);
}

static void collect(ScanView *self)
{
    unsigned counts[VERDICT_COUNT];

    g_mutex_lock(&self->lock);
    guint n = self->dirty->len;
    PortStory *stories = g_new(PortStory, n);
    for (guint i = 0; i < n; i++) {
        guint16 port = g_array_index(self->dirty, guint16, i);
        self->is_dirty[port] = 0;
        stories[i] = *scan_watch_port(self->watch, port);
    }
    g_array_set_size(self->dirty, 0);
    memcpy(counts, scan_watch_counts(self->watch), sizeof counts);
    g_mutex_unlock(&self->lock);

    GPtrArray *added = g_ptr_array_new_with_free_func(g_object_unref);
    gboolean moved = FALSE;
    for (guint i = 0; i < n; i++) {
        StoryRow *row = self->row_of[stories[i].port];
        if (row) {
            moved |= row->story.verdict != stories[i].verdict;
            row->story = stories[i];
            g_signal_emit(row, row_changed, 0);
        } else {
            row = g_object_new(STORY_TYPE_ROW, NULL);
            row->story = stories[i];
            row->placed = stories[i].verdict;
            self->row_of[stories[i].port] = row;
            g_ptr_array_add(added, row);
        }
    }
    guint total = g_list_model_get_n_items(G_LIST_MODEL(self->rows));
    if (added->len > 0) {
        g_list_store_splice(self->rows, total, 0, added->pdata, added->len);
        total += added->len;
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "table");
    }
    /* Sorting tens of thousands of rows is only worth it once, at the end. */
    if (moved && (total <= LIVE_SORT_LIMIT || !self->capture))
        sort_rows(self);
    g_ptr_array_unref(added);
    g_free(stories);

    for (int i = 0; i < VERDICT_COUNT; i++) {
        if (!self->counts[i])
            continue;
        char *text = g_strdup_printf("%u", counts[i]);
        gtk_label_set_text(GTK_LABEL(self->counts[i]), text);
        g_free(text);
    }
}

static gboolean refresh(gpointer data)
{
    collect(data);
    return G_SOURCE_CONTINUE;
}

/* Stops capturing and settles the ports that never answered. */
static void settle(ScanView *self)
{
    if (!self->capture)
        return;
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    CaptureStats stats = capture_stats(self->capture);
    g_clear_pointer(&self->capture, capture_stop);

    /* The capture thread is gone, but its last changes still count. */
    g_mutex_lock(&self->lock);
    for (guint port = 1; port < PORTS; port++) {
        const PortStory *story = scan_watch_port(self->watch, (guint16)port);
        guint16 value = (guint16)port;
        if (story && story->verdict == VERDICT_WAITING && !self->is_dirty[port]) {
            self->is_dirty[port] = 1;
            g_array_append_val(self->dirty, value);
        }
    }
    scan_watch_finish(self->watch);
    g_mutex_unlock(&self->lock);
    collect(self);
    sort_rows(self);

    guint seen = g_list_model_get_n_items(G_LIST_MODEL(self->rows));
    char *text = stats.dropped
                     ? g_strdup_printf("%s · %u ports seen · %lu packets missed, so some results "
                                       "may be wrong", self->address, seen, stats.dropped)
                     : g_strdup_printf("%s · %u ports seen · %lu packets", self->address, seen,
                                       stats.captured);
    gtk_label_set_text(GTK_LABEL(self->status), text);
    g_free(text);
    if (seen == 0)
        show_message(self, "network-idle-symbolic", "No scan packets",
                     "The scan ended before any connection attempt was seen.");
}

static gboolean on_linger_over(gpointer data)
{
    ScanView *self = data;
    self->linger_id = 0;
    settle(self);
    return G_SOURCE_REMOVE;
}

void scan_view_end(ScanView *self)
{
    if (self->capture && !self->linger_id)
        self->linger_id = g_timeout_add(LINGER_MS, on_linger_over, self);
}

void scan_view_begin(ScanView *self, const char *address, guint first_port, guint last_port)
{
    char filter[160], error[CAPTURE_ERROR_LEN];

    g_clear_handle_id(&self->linger_id, g_source_remove);
    settle(self);

    g_free(self->address);
    self->address = g_strdup(address);
    /* A link-local address can end in "%eth0"; packets do not carry that part. */
    char *scope = strchr(self->address, '%');
    if (scope)
        *scope = '\0';

    g_list_store_remove_all(self->rows);
    memset(self->row_of, 0, PORTS * sizeof *self->row_of);
    memset(self->is_dirty, 0, PORTS);
    g_array_set_size(self->dirty, 0);
    g_clear_pointer(&self->watch, scan_watch_free);
    for (int i = 0; i < VERDICT_COUNT; i++)
        if (self->counts[i])
            gtk_label_set_text(GTK_LABEL(self->counts[i]), "–");
    gtk_label_set_text(GTK_LABEL(self->status), "");

    self->watch = scan_watch_new(self->address, (guint16)first_port, (guint16)last_port);
    if (!self->watch ||
        !scan_watch_filter(self->address, (guint16)first_port, (guint16)last_port, filter,
                           sizeof filter)) {
        show_message(self, "dialog-warning-symbolic", "Could not follow the scan",
                     "The scan itself is not affected.");
        return;
    }
    switch (capture_start("any", filter, on_packet, self, &self->capture, error)) {
    case CAPTURE_OK:
        break;
    case CAPTURE_NO_PERMISSION:
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "permission");
        return;
    default:
        show_message(self, "dialog-warning-symbolic", "Could not follow the scan", error);
        return;
    }
    show_message(self, "network-receive-symbolic", "Listening",
                 "Each port appears here with the packets that decide its result.");
    char *text = g_strdup_printf("Following the scan of %s", self->address);
    gtk_label_set_text(GTK_LABEL(self->status), text);
    g_free(text);
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
}

/* ---- Layout ---- */

static GtkWidget *build_table(ScanView *self)
{
    static const TableColumn port = {"Port", port_text, NULL, "count", FALSE};
    static const TableColumn result = {"Result", result_text, result_color, NULL, FALSE};
    static const TableColumn exchange = {"What was sent and received", exchange_text, NULL,
                                         "latency", TRUE};
    static const TableColumn reply = {"Reply time", reply_text, NULL, "latency", FALSE};

    GtkWidget *view = gtk_column_view_new(NULL);
    gtk_widget_add_css_class(view, "results");
    GtkColumnView *cv = GTK_COLUMN_VIEW(view);
    GtkColumnViewColumn *port_column = table_add_column(cv, &port);
    GtkColumnViewColumn *result_column = table_add_column(cv, &result);
    self->exchange_column = table_add_column(cv, &exchange);
    self->reply_column = table_add_column(cv, &reply);

    GtkSorter *by_port = GTK_SORTER(gtk_custom_sorter_new(compare_port, NULL, NULL));
    gtk_column_view_column_set_sorter(port_column, by_port);
    g_object_unref(by_port);
    self->result_sorter = GTK_SORTER(gtk_custom_sorter_new(compare_result, NULL, NULL));
    gtk_column_view_column_set_sorter(result_column, self->result_sorter);

    GtkSortListModel *sorted = gtk_sort_list_model_new(
        g_object_ref(G_LIST_MODEL(self->rows)), g_object_ref(gtk_column_view_get_sorter(cv)));
    GtkSelectionModel *selection =
        GTK_SELECTION_MODEL(gtk_no_selection_new(G_LIST_MODEL(sorted)));
    gtk_column_view_set_model(cv, selection);
    g_object_unref(selection);
    gtk_column_view_sort_by_column(cv, result_column, GTK_SORT_ASCENDING);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    return scroll;
}

static GtkWidget *build_counts(ScanView *self)
{
    static const struct { Verdict verdict; const char *swatch; } cells[] = {
        {VERDICT_OPEN, "open"}, {VERDICT_CLOSED, "closed"},
        {VERDICT_REJECTED, "filtered"}, {VERDICT_SILENT, "filtered"},
    };
    GtkWidget *flow = gtk_flow_box_new(); /* wraps when narrow */
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(flow), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(flow), G_N_ELEMENTS(cells));
    gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(flow), 14);
    for (guint i = 0; i < G_N_ELEMENTS(cells); i++) {
        GtkWidget *cell = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        GtkWidget *mark = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
        GtkWidget *value = gtk_label_new("–");
        gtk_widget_add_css_class(mark, "swatch");
        gtk_widget_add_css_class(mark, cells[i].swatch);
        gtk_widget_set_valign(mark, GTK_ALIGN_CENTER);
        gtk_widget_add_css_class(value, "count");
        gtk_box_append(GTK_BOX(cell), mark);
        gtk_box_append(GTK_BOX(cell), gtk_label_new(verdict_name(cells[i].verdict)));
        gtk_box_append(GTK_BOX(cell), value);
        gtk_flow_box_append(GTK_FLOW_BOX(flow), cell);
        gtk_widget_set_focusable(gtk_widget_get_parent(cell), FALSE);
        self->counts[cells[i].verdict] = value;
    }
    return flow;
}

void scan_view_set_narrow(ScanView *self, gboolean narrow)
{
    gtk_column_view_column_set_visible(self->reply_column, !narrow);
    gtk_column_view_column_set_title(self->exchange_column,
                                     narrow ? "Packets" : "What was sent and received");
}

static void scan_view_dispose(GObject *object)
{
    ScanView *self = SCAN_VIEW(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_handle_id(&self->linger_id, g_source_remove);
    g_clear_pointer(&self->capture, capture_stop);
    g_clear_object(&self->rows);
    g_clear_object(&self->result_sorter);
    G_OBJECT_CLASS(scan_view_parent_class)->dispose(object);
}

static void scan_view_finalize(GObject *object)
{
    ScanView *self = SCAN_VIEW(object);
    scan_watch_free(self->watch);
    g_array_unref(self->dirty);
    g_free(self->is_dirty);
    g_free(self->row_of);
    g_free(self->address);
    g_mutex_clear(&self->lock);
    G_OBJECT_CLASS(scan_view_parent_class)->finalize(object);
}

static void scan_view_class_init(ScanViewClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = scan_view_dispose;
    G_OBJECT_CLASS(klass)->finalize = scan_view_finalize;
}

static void scan_view_init(ScanView *self)
{
    g_mutex_init(&self->lock);
    self->rows = g_list_store_new(STORY_TYPE_ROW);
    self->row_of = g_new0(StoryRow *, PORTS);
    self->is_dirty = g_new0(guint8, PORTS);
    self->dirty = g_array_new(FALSE, FALSE, sizeof(guint16));

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    self->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->stack), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->stack), build_table(self), "table");
    gtk_stack_add_named(GTK_STACK(self->stack), table_permission_page(), "permission");
    gtk_widget_set_vexpand(self->stack, TRUE);

    self->status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");

    GtkWidget *title = gtk_label_new("Why each port got its result");
    gtk_label_set_xalign(GTK_LABEL(title), 0);
    gtk_label_set_wrap(GTK_LABEL(title), TRUE);
    gtk_widget_add_css_class(title, "panel-title");

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(box, "panel");
    gtk_box_append(GTK_BOX(box), title);
    gtk_box_append(GTK_BOX(box), self->status);
    gtk_box_append(GTK_BOX(box), build_counts(self));
    gtk_box_append(GTK_BOX(box), self->stack);
    adw_bin_set_child(ADW_BIN(self), box);
    show_message(self, "network-wired-symbolic", "No scan yet",
                 "Start a scan on the Scanner page. Its packets are explained here, port by port.");
}

GtkWidget *scan_view_new(void)
{
    return g_object_new(SCAN_TYPE_VIEW, NULL);
}
