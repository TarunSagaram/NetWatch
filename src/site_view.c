#include "site_view.h"

#include <string.h>

#include "capture.h"
#include "site_watch.h"
#include "table.h"

#define REFRESH_MS 250

/* ---- One site ---- */

#define SITE_TYPE_ROW (site_row_get_type())
G_DECLARE_FINAL_TYPE(SiteRow, site_row, SITE, ROW, GObject)

struct _SiteRow {
    GObject parent;
    Site site;
};
G_DEFINE_FINAL_TYPE(SiteRow, site_row, G_TYPE_OBJECT)

static guint row_changed;

static void site_row_class_init(SiteRowClass *klass)
{
    row_changed = g_signal_new("changed", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
                               NULL, NULL, G_TYPE_NONE, 0);
}
static void site_row_init(SiteRow *row) { (void)row; }

static void name_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, SITE_ROW(row)->site.name, size);
}
static void address_text(gpointer row, char *text, gsize size)
{
    const Site *site = &SITE_ROW(row)->site;
    g_strlcpy(text, site->missing ? "No such site" : site->address, size);
}
static const char *address_color(gpointer row)
{
    return SITE_ROW(row)->site.missing ? "site-missing" : NULL;
}
static void seen_text(gpointer row, char *text, gsize size)
{
    const Site *site = &SITE_ROW(row)->site;
    g_strlcpy(text, site->connections == 0 ? "DNS" : site->lookups == 0 ? "HTTPS" : "DNS, HTTPS",
              size);
}
static const char *seen_color(gpointer row)
{
    return SITE_ROW(row)->site.connections > 0 ? "proto-tcp" : NULL;
}
static void lookups_text(gpointer row, char *text, gsize size)
{
    g_snprintf(text, size, "%lu", SITE_ROW(row)->site.lookups);
}
static void connections_text(gpointer row, char *text, gsize size)
{
    g_snprintf(text, size, "%lu", SITE_ROW(row)->site.connections);
}
static void last_text(gpointer row, char *text, gsize size)
{
    GDateTime *when = g_date_time_new_from_unix_local(SITE_ROW(row)->site.last.tv_sec);
    char *clock = when ? g_date_time_format(when, "%H:%M:%S") : NULL;
    g_strlcpy(text, clock ? clock : "?", size);
    g_free(clock);
    g_clear_pointer(&when, g_date_time_unref);
}

/* ---- The view ---- */

struct _SiteView {
    AdwBin parent;

    GtkWidget *controls, *device, *search, *button, *clear;
    GtkWidget *headline, *status, *stack, *empty, *table;
    GtkColumnViewColumn *address_column, *lookups_column, *connections_column, *last_column;
    GListStore *rows; /* SiteRow, newest first */
    GtkStringFilter *filter;

    Capture *capture;
    guint refresh_id;

    GMutex lock; /* the capture thread also uses the watch */
    SiteWatch *watch;
    unsigned shown_change;
};
G_DEFINE_FINAL_TYPE(SiteView, site_view, ADW_TYPE_BIN)

static guint site_chosen;

/* Runs on the capture thread. */
static void on_packet(const CapturedPacket *packet, void *user)
{
    SiteView *self = user;
    g_mutex_lock(&self->lock);
    site_watch_packet(self->watch, &packet->info, packet->data, packet->time);
    g_mutex_unlock(&self->lock);
}

static void show_message(SiteView *self, const char *icon, const char *title, const char *text)
{
    table_set_status(ADW_STATUS_PAGE(self->empty), icon, title, text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "empty");
}

/* Under WSL, the browser's traffic is on the Windows side, out of reach. */
static gboolean is_wsl(void)
{
    char *version = NULL;
    g_file_get_contents("/proc/version", &version, NULL, NULL);
    gboolean found = version && strstr(version, "microsoft");
    g_free(version);
    return found;
}

static void show_empty(SiteView *self)
{
    if (self->capture)
        show_message(self, "network-receive-symbolic", "Listening",
                     is_wsl() ? "Sites appear here as they are contacted. In WSL, only programs "
                                "inside Linux are seen, not the browser in Windows."
                              : "Sites appear here as they are contacted.");
    else
        show_message(self, "web-browser-symbolic", "Ready to watch",
                     "See which sites the programs on this computer contact, even over HTTPS. "
                     "Nothing leaves this computer.");
}

static void set_status(SiteView *self, CaptureStats stats)
{
    guint n = g_list_model_get_n_items(G_LIST_MODEL(self->rows));
    char *text = g_strdup_printf("%u site%s", n, n == 1 ? "" : "s");
    gtk_label_set_text(GTK_LABEL(self->headline), text);
    g_free(text);

    GString *status = g_string_new(self->capture ? "Watching" : "Stopped");
    if (n > 0)
        g_string_append(status, " · choose a site to check its certificate");
    if (stats.dropped)
        g_string_append_printf(status, " · %lu packets missed", stats.dropped);
    gtk_label_set_text(GTK_LABEL(self->status), status->str);
    g_string_free(status, TRUE);
}

static void sync_rows(SiteView *self, const Site *sites, size_t n)
{
    GListModel *model = G_LIST_MODEL(self->rows);
    size_t i = 0;

    /* The rows are newest first and the sites oldest first, so start at the end. */
    for (guint at = g_list_model_get_n_items(model); at > 0; at--) {
        SiteRow *row = g_list_model_get_item(model, at - 1);
        if (i < n && row->site.id == sites[i].id) {
            if (row->site.change != sites[i].change) {
                row->site = sites[i];
                g_signal_emit(row, row_changed, 0);
            }
            i++;
        } else {
            g_list_store_remove(self->rows, at - 1);
        }
        g_object_unref(row);
    }
    if (i == n)
        return;
    GPtrArray *added = g_ptr_array_new_with_free_func(g_object_unref);
    for (size_t k = n; k > i; k--) {
        SiteRow *row = g_object_new(SITE_TYPE_ROW, NULL);
        row->site = sites[k - 1];
        g_ptr_array_add(added, row);
    }
    GtkAdjustment *scroll = gtk_scrollable_get_vadjustment(GTK_SCROLLABLE(self->table));
    gboolean at_top = gtk_adjustment_get_value(scroll) < 10;
    g_list_store_splice(self->rows, 0, 0, added->pdata, added->len);
    g_ptr_array_unref(added);
    /* The table holds on to the rows in view, which would hide the new ones. */
    if (at_top && g_list_model_get_n_items(
                      G_LIST_MODEL(gtk_column_view_get_model(GTK_COLUMN_VIEW(self->table)))) > 0)
        gtk_column_view_scroll_to(GTK_COLUMN_VIEW(self->table), 0, NULL, GTK_LIST_SCROLL_NONE,
                                  NULL);
}

/* Brings the screen in line with the watch. */
static void collect(SiteView *self)
{
    g_mutex_lock(&self->lock);
    unsigned change = site_watch_change(self->watch);
    size_t n = site_watch_count(self->watch);
    Site *sites = NULL;
    if (change != self->shown_change && n > 0)
        sites = g_memdup2(site_watch_site(self->watch, 0), n * sizeof *sites);
    g_mutex_unlock(&self->lock);

    if (change != self->shown_change) {
        sync_rows(self, sites, n);
        self->shown_change = change;
        gtk_widget_set_sensitive(self->clear, n > 0);
        if (n > 0)
            gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "table");
        else
            show_empty(self);
    }
    g_free(sites);
}

static void set_running(SiteView *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Watch");
    if (running)
        gtk_widget_add_css_class(self->button, "stop");
    else
        gtk_widget_remove_css_class(self->button, "stop");
    gtk_widget_set_sensitive(self->device, !running);
}

static void stop(SiteView *self)
{
    CaptureStats stats = capture_stats(self->capture);
    g_clear_pointer(&self->capture, capture_stop);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    set_running(self, FALSE);
    collect(self);
    set_status(self, stats);
    if (g_list_model_get_n_items(G_LIST_MODEL(self->rows)) == 0)
        show_empty(self);
}

static gboolean refresh(gpointer data)
{
    SiteView *self = data;
    char error[CAPTURE_ERROR_LEN];

    if (capture_running(self->capture, error)) {
        collect(self);
        set_status(self, capture_stats(self->capture));
        return G_SOURCE_CONTINUE;
    }
    self->refresh_id = 0; /* returning G_SOURCE_REMOVE removes it */
    stop(self);
    if (error[0])
        gtk_label_set_text(GTK_LABEL(self->status), error);
    return G_SOURCE_REMOVE;
}

static void start(SiteView *self)
{
    char error[CAPTURE_ERROR_LEN];
    GtkStringObject *item = gtk_drop_down_get_selected_item(GTK_DROP_DOWN(self->device));

    if (!item)
        return;
    switch (capture_start(gtk_string_object_get_string(item), site_watch_filter, on_packet, self,
                          &self->capture, error)) {
    case CAPTURE_OK:
        break;
    case CAPTURE_NO_PERMISSION:
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "permission");
        return;
    default:
        show_message(self, "dialog-warning-symbolic", "Could not start", error);
        return;
    }
    set_running(self, TRUE);
    set_status(self, (CaptureStats){0});
    if (g_list_model_get_n_items(G_LIST_MODEL(self->rows)) == 0)
        show_empty(self);
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
}

static void on_button(SiteView *self)
{
    if (self->capture)
        stop(self);
    else
        start(self);
}

static void on_clear(SiteView *self)
{
    g_mutex_lock(&self->lock);
    site_watch_clear(self->watch);
    g_mutex_unlock(&self->lock);
    collect(self);
    set_status(self, (CaptureStats){0});
}

static void on_search(SiteView *self)
{
    gtk_string_filter_set_search(self->filter,
                                 gtk_editable_get_text(GTK_EDITABLE(self->search)));
}

static void on_activated(SiteView *self, guint position, GtkColumnView *view)
{
    SiteRow *row =
        g_list_model_get_item(G_LIST_MODEL(gtk_column_view_get_model(view)), position);
    if (row)
        g_signal_emit(self, site_chosen, 0, row->site.name);
    g_clear_object(&row);
}

void site_view_set_narrow(SiteView *self, gboolean narrow)
{
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->controls),
                                   narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_hexpand(self->button, narrow);
    gtk_column_view_column_set_visible(self->address_column, !narrow);
    gtk_column_view_column_set_visible(self->lookups_column, !narrow);
    gtk_column_view_column_set_visible(self->connections_column, !narrow);
    gtk_column_view_column_set_visible(self->last_column, !narrow);
}

/* ---- Layout ---- */

static char *row_name(SiteRow *row)
{
    return g_strdup(row->site.name);
}

static GtkWidget *build_table(SiteView *self)
{
    static const TableColumn name = {"Site", name_text, NULL, "site", TRUE};
    static const TableColumn seen = {"Seen in", seen_text, seen_color, "count", FALSE};
    static const TableColumn address = {"Address", address_text, address_color, "latency", TRUE};
    static const TableColumn lookups = {"Lookups", lookups_text, NULL, "latency", FALSE};
    static const TableColumn connections = {"Connections", connections_text, NULL, "latency",
                                            FALSE};
    static const TableColumn last = {"Last seen", last_text, NULL, "latency", FALSE};

    GtkExpression *text =
        gtk_cclosure_expression_new(G_TYPE_STRING, NULL, 0, NULL, G_CALLBACK(row_name), NULL, NULL);
    self->filter = gtk_string_filter_new(text);
    GtkFilterListModel *found = gtk_filter_list_model_new(
        g_object_ref(G_LIST_MODEL(self->rows)), g_object_ref(GTK_FILTER(self->filter)));
    GtkNoSelection *model = gtk_no_selection_new(G_LIST_MODEL(found));

    GtkWidget *view = gtk_column_view_new(GTK_SELECTION_MODEL(model));
    self->table = view;
    gtk_widget_add_css_class(view, "results");
    GtkColumnView *cv = GTK_COLUMN_VIEW(view);
    gtk_column_view_set_single_click_activate(cv, TRUE);
    g_signal_connect_object(view, "activate", G_CALLBACK(on_activated), self, G_CONNECT_SWAPPED);
    table_add_column(cv, &name);
    table_add_column(cv, &seen);
    self->address_column = table_add_column(cv, &address);
    self->lookups_column = table_add_column(cv, &lookups);
    self->connections_column = table_add_column(cv, &connections);
    self->last_column = table_add_column(cv, &last);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), view);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    return scroll;
}

static void add_device(const char *name, void *names)
{
    gtk_string_list_append(names, name);
}

static GtkWidget *build_controls(SiteView *self, char error[CAPTURE_ERROR_LEN])
{
    GtkStringList *names = gtk_string_list_new(NULL);
    capture_list_devices(add_device, names, error);

    self->device = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_widget_set_tooltip_text(self->device, "Network interface");
    for (guint i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(names)); i++)
        if (strcmp(gtk_string_list_get_string(names, i), "any") == 0)
            gtk_drop_down_set_selected(GTK_DROP_DOWN(self->device), i);

    self->search = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(self->search), "Find a site");
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->search), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Find a site", -1);
    gtk_widget_set_hexpand(self->search, TRUE);
    g_signal_connect_swapped(self->search, "changed", G_CALLBACK(on_search), self);

    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(on_button), self);
    self->clear = gtk_button_new_from_icon_name("user-trash-symbolic");
    gtk_widget_set_tooltip_text(self->clear, "Clear the list");
    gtk_widget_add_css_class(self->clear, "flat");
    gtk_widget_add_css_class(self->clear, "options");
    gtk_widget_set_sensitive(self->clear, FALSE);
    g_signal_connect_swapped(self->clear, "clicked", G_CALLBACK(on_clear), self);

    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(buttons), self->clear);
    gtk_box_append(GTK_BOX(buttons), self->button);

    self->controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(self->controls, "command-bar");
    gtk_box_append(GTK_BOX(self->controls), self->device);
    gtk_box_append(GTK_BOX(self->controls), self->search);
    gtk_box_append(GTK_BOX(self->controls), buttons);
    return self->controls;
}

static void site_view_dispose(GObject *object)
{
    SiteView *self = SITE_VIEW(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_pointer(&self->capture, capture_stop);
    g_clear_object(&self->filter);
    g_clear_object(&self->rows);
    G_OBJECT_CLASS(site_view_parent_class)->dispose(object);
}

static void site_view_finalize(GObject *object)
{
    SiteView *self = SITE_VIEW(object);
    site_watch_free(self->watch);
    g_mutex_clear(&self->lock);
    G_OBJECT_CLASS(site_view_parent_class)->finalize(object);
}

static void site_view_class_init(SiteViewClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = site_view_dispose;
    G_OBJECT_CLASS(klass)->finalize = site_view_finalize;
    site_chosen = g_signal_new("site-chosen", G_TYPE_FROM_CLASS(klass), G_SIGNAL_RUN_LAST, 0, NULL,
                               NULL, NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
}

static void site_view_init(SiteView *self)
{
    char error[CAPTURE_ERROR_LEN];

    g_mutex_init(&self->lock);
    self->watch = site_watch_new();
    if (!self->watch)
        g_error("Not enough memory");
    self->rows = g_list_store_new(SITE_TYPE_ROW);

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    self->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->stack), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->stack), build_table(self), "table");
    gtk_stack_add_named(GTK_STACK(self->stack), table_permission_page(), "permission");
    gtk_widget_set_vexpand(self->stack, TRUE);

    self->headline = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->headline), 0);
    gtk_widget_add_css_class(self->headline, "headline");
    self->status = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");

    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(panel, "panel");
    gtk_box_append(GTK_BOX(panel), self->headline);
    gtk_box_append(GTK_BOX(panel), self->status);
    gtk_box_append(GTK_BOX(panel), self->stack);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_box_append(GTK_BOX(box), build_controls(self, error));
    gtk_box_append(GTK_BOX(box), panel);
    adw_bin_set_child(ADW_BIN(self), box);

    set_running(self, FALSE);
    set_status(self, (CaptureStats){0});
    gtk_label_set_text(GTK_LABEL(self->status), "Not watching");
    show_empty(self);
    if (error[0])
        show_message(self, "dialog-warning-symbolic", "No interfaces", error);
}

GtkWidget *site_view_new(void)
{
    return g_object_new(SITE_TYPE_VIEW, NULL);
}
