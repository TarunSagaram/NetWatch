#include "packet_view.h"

#include "capture.h"
#include "table.h"

#define REFRESH_MS 50
#define BATCH 2048
#define MAX_ROWS 10000 /* older packets are dropped, so memory stays bounded */

/* ---- One captured packet ---- */

#define PACKET_TYPE_ROW (packet_row_get_type())
G_DECLARE_FINAL_TYPE(PacketRow, packet_row, PACKET, ROW, GObject)

struct _PacketRow {
    GObject parent;
    CapturedPacket *packet;
};
G_DEFINE_FINAL_TYPE(PacketRow, packet_row, G_TYPE_OBJECT)

static void packet_row_finalize(GObject *object)
{
    g_free(PACKET_ROW(object)->packet);
    G_OBJECT_CLASS(packet_row_parent_class)->finalize(object);
}
static void packet_row_class_init(PacketRowClass *klass)
{
    G_OBJECT_CLASS(klass)->finalize = packet_row_finalize;
}
static void packet_row_init(PacketRow *row) { (void)row; }

static void format_time(const struct timeval *time, char *text, gsize size)
{
    GDateTime *when = g_date_time_new_from_unix_local(time->tv_sec);
    char *clock = when ? g_date_time_format(when, "%H:%M:%S") : NULL;
    g_snprintf(text, size, "%s.%03d", clock ? clock : "?", (int)(time->tv_usec / 1000));
    g_free(clock);
    g_clear_pointer(&when, g_date_time_unref);
}

static void time_text(gpointer row, char *text, gsize size)
{
    format_time(&PACKET_ROW(row)->packet->time, text, size);
}
static void source_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, PACKET_ROW(row)->packet->info.src, size);
}
static void destination_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, PACKET_ROW(row)->packet->info.dst, size);
}
static void protocol_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, protocol_name(PACKET_ROW(row)->packet->info.protocol), size);
}
static void length_text(gpointer row, char *text, gsize size)
{
    g_snprintf(text, size, "%u", PACKET_ROW(row)->packet->wire_length);
}
static void info_text(gpointer row, char *text, gsize size)
{
    g_strlcpy(text, PACKET_ROW(row)->packet->info.summary, size);
}

static const char *protocol_color(gpointer row)
{
    switch (PACKET_ROW(row)->packet->info.protocol) {
    case PROTO_TCP: return "proto-tcp";
    case PROTO_UDP: return "proto-udp";
    case PROTO_ICMP:
    case PROTO_ICMPV6: return "proto-icmp";
    case PROTO_ARP: return "proto-arp";
    default: return "dim-label";
    }
}

/* ---- The view ---- */

struct _PacketView {
    AdwBin parent;

    GtkWidget *controls, *device, *filter, *button, *clear;
    GtkWidget *stack, *empty, *status;
    GtkWidget *table, *scroll, *details, *detail_title, *hex;
    GtkColumnViewColumn *time_column, *length_column;
    GListStore *rows;
    GtkSingleSelection *selection;

    Capture *capture;
    CapturedPacket *batch;
    gulong shown;
    gboolean follow; /* keep the newest packet in view */
    guint refresh_id;
};
G_DEFINE_FINAL_TYPE(PacketView, packet_view, ADW_TYPE_BIN)

static void set_status(PacketView *self, CaptureStats stats, gboolean running)
{
    GString *text = g_string_new(running ? "Capturing" : "Stopped");
    guint kept = g_list_model_get_n_items(G_LIST_MODEL(self->rows));

    g_string_append_printf(text, " · %lu packets", stats.captured);
    if (self->shown > kept)
        g_string_append_printf(text, " · showing the last %u", kept);
    if (stats.dropped)
        g_string_append_printf(text, " · %lu missed", stats.dropped);
    gtk_label_set_text(GTK_LABEL(self->status), text->str);
    g_string_free(text, TRUE);
}

/* Following stops when the user scrolls up, and resumes at the bottom. The list may
 * settle a row or two short of the bottom by itself, which does not count. */
static void on_scrolled(GtkAdjustment *scroll, PacketView *self)
{
    self->follow = gtk_adjustment_get_value(scroll) >=
                   gtk_adjustment_get_upper(scroll) - gtk_adjustment_get_page_size(scroll) - 120;
}

/* Moves waiting packets into the table. */
static void collect(PacketView *self)
{
    GPtrArray *added = g_ptr_array_new_with_free_func(g_object_unref);
    size_t n;

    /* The bound keeps one refresh short, however fast packets arrive. */
    while (added->len < MAX_ROWS && (n = capture_drain(self->capture, self->batch, BATCH)) > 0) {
        for (size_t i = 0; i < n; i++) {
            PacketRow *row = g_object_new(PACKET_TYPE_ROW, NULL);
            row->packet = g_memdup2(&self->batch[i], sizeof self->batch[i]);
            g_ptr_array_add(added, row);
        }
    }
    if (added->len > 0) {
        GListModel *model = G_LIST_MODEL(self->rows);
        gboolean follow = self->follow; /* changing the list can move it */
        guint skip = added->len > MAX_ROWS ? added->len - MAX_ROWS : 0;
        self->shown += added->len;
        g_list_store_splice(self->rows, g_list_model_get_n_items(model), 0,
                            added->pdata + skip, added->len - skip);
        guint total = g_list_model_get_n_items(model);
        if (total > MAX_ROWS)
            g_list_store_splice(self->rows, 0, total - MAX_ROWS, NULL, 0);
        if (follow)
            gtk_column_view_scroll_to(GTK_COLUMN_VIEW(self->table),
                                      g_list_model_get_n_items(model) - 1, NULL,
                                      GTK_LIST_SCROLL_NONE, NULL);
        self->follow = follow;
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "table");
        gtk_widget_set_sensitive(self->clear, TRUE);
    }
    g_ptr_array_unref(added);
}

static void set_running(PacketView *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Capture");
    if (running)
        gtk_widget_add_css_class(self->button, "stop");
    else
        gtk_widget_remove_css_class(self->button, "stop");
    gtk_widget_set_sensitive(self->device, !running);
    gtk_widget_set_sensitive(self->filter, !running);
}

static void show_message(PacketView *self, const char *icon, const char *title, const char *text)
{
    table_set_status(ADW_STATUS_PAGE(self->empty), icon, title, text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "empty");
}

static void stop(PacketView *self)
{
    collect(self);
    set_status(self, capture_stats(self->capture), FALSE);
    g_clear_pointer(&self->capture, capture_stop);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    set_running(self, FALSE);
    if (g_list_model_get_n_items(G_LIST_MODEL(self->rows)) == 0)
        show_message(self, "network-idle-symbolic", "No packets",
                     "Nothing matching crossed this interface while capturing.");
}

static gboolean refresh(gpointer data)
{
    PacketView *self = data;
    char error[CAPTURE_ERROR_LEN];

    collect(self);
    if (capture_running(self->capture, error)) {
        set_status(self, capture_stats(self->capture), TRUE);
        return G_SOURCE_CONTINUE;
    }
    self->refresh_id = 0; /* returning G_SOURCE_REMOVE removes it */
    stop(self);
    if (error[0])
        gtk_label_set_text(GTK_LABEL(self->status), error);
    return G_SOURCE_REMOVE;
}

static void clear(PacketView *self)
{
    g_list_store_remove_all(self->rows);
    self->shown = 0;
    self->follow = TRUE;
    gtk_widget_set_sensitive(self->clear, FALSE);
    if (self->capture)
        show_message(self, "network-receive-symbolic", "Listening",
                     "Packets appear here as they arrive.");
    else
        show_message(self, "network-receive-symbolic", "Ready to capture",
                     "Pick an interface, then start the capture.");
}

static void start(PacketView *self)
{
    char error[CAPTURE_ERROR_LEN];
    GtkStringObject *item = gtk_drop_down_get_selected_item(GTK_DROP_DOWN(self->device));

    gtk_widget_remove_css_class(self->filter, "error");
    if (!item)
        return;
    CaptureResult result =
        capture_start(gtk_string_object_get_string(item),
                      gtk_editable_get_text(GTK_EDITABLE(self->filter)), NULL, NULL,
                      &self->capture, error);
    if (result == CAPTURE_NO_PERMISSION) {
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "permission");
        return;
    }
    if (result == CAPTURE_BAD_FILTER)
        gtk_widget_add_css_class(self->filter, "error");
    if (result != CAPTURE_OK) {
        show_message(self, "dialog-warning-symbolic", "Could not start", error);
        return;
    }
    clear(self);
    set_running(self, TRUE);
    set_status(self, (CaptureStats){0}, TRUE);
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
}

static void on_button(PacketView *self)
{
    if (self->capture)
        stop(self);
    else
        start(self);
}

static void on_filter_activated(PacketView *self)
{
    if (!self->capture)
        start(self);
}

static void on_filter_changed(PacketView *self)
{
    gtk_widget_remove_css_class(self->filter, "error");
}

/* ---- Details of the selected packet ---- */

static char *hex_dump(const guint8 *data, gsize length)
{
    GString *text = g_string_new(NULL);
    for (gsize at = 0; at < length; at += 16) {
        g_string_append_printf(text, "%04x  ", (unsigned)at);
        for (gsize i = 0; i < 16; i++) {
            if (at + i < length)
                g_string_append_printf(text, "%02x ", data[at + i]);
            else
                g_string_append(text, "   ");
            if (i == 7)
                g_string_append_c(text, ' ');
        }
        g_string_append_c(text, ' ');
        for (gsize i = 0; i < 16 && at + i < length; i++)
            g_string_append_c(text, g_ascii_isprint(data[at + i]) ? (char)data[at + i] : '.');
        g_string_append_c(text, '\n');
    }
    return g_string_free(text, FALSE);
}

static void on_selected(PacketView *self)
{
    PacketRow *row = gtk_single_selection_get_selected_item(self->selection);
    gtk_widget_set_visible(self->details, row != NULL);
    if (!row)
        return;

    const CapturedPacket *p = row->packet;
    char when[32];
    format_time(&p->time, when, sizeof when);
    char *title = g_strdup_printf("%s  %s → %s  %s\n%s · %u bytes%s", protocol_name(p->info.protocol),
                                  p->info.src[0] ? p->info.src : "?",
                                  p->info.dst[0] ? p->info.dst : "?", p->info.summary, when,
                                  p->wire_length,
                                  p->wire_length > p->raw_length ? ", start shown" : "");
    char *dump = hex_dump(p->raw, p->raw_length);
    gtk_label_set_text(GTK_LABEL(self->detail_title), title);
    gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(self->hex)), dump, -1);
    g_free(dump);
    g_free(title);
}

static void on_close_details(PacketView *self)
{
    gtk_single_selection_set_selected(self->selection, GTK_INVALID_LIST_POSITION);
}

/* ---- Layout ---- */

static GtkWidget *build_table(PacketView *self)
{
    static const TableColumn time = {"Time", time_text, NULL, "latency", FALSE};
    static const TableColumn source = {"Source", source_text, NULL, "latency", TRUE};
    static const TableColumn destination = {"Destination", destination_text, NULL, "latency", TRUE};
    static const TableColumn protocol = {"Protocol", protocol_text, protocol_color, "count", FALSE};
    static const TableColumn length = {"Bytes", length_text, NULL, "latency", FALSE};
    static const TableColumn info = {"Info", info_text, NULL, NULL, TRUE};

    self->selection = gtk_single_selection_new(g_object_ref(G_LIST_MODEL(self->rows)));
    gtk_single_selection_set_autoselect(self->selection, FALSE);
    gtk_single_selection_set_can_unselect(self->selection, TRUE);
    gtk_single_selection_set_selected(self->selection, GTK_INVALID_LIST_POSITION);
    g_signal_connect_swapped(self->selection, "notify::selected-item", G_CALLBACK(on_selected),
                             self);

    GtkWidget *view = gtk_column_view_new(g_object_ref(GTK_SELECTION_MODEL(self->selection)));
    gtk_widget_add_css_class(view, "results");
    GtkColumnView *cv = GTK_COLUMN_VIEW(view);
    self->table = view;
    self->time_column = table_add_column(cv, &time);
    table_add_column(cv, &source);
    table_add_column(cv, &destination);
    table_add_column(cv, &protocol);
    self->length_column = table_add_column(cv, &length);
    table_add_column(cv, &info);

    self->scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(self->scroll), view);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(self->scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(self->scroll, TRUE);

    GtkAdjustment *scroll =
        gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(self->scroll));
    g_signal_connect_object(scroll, "value-changed", G_CALLBACK(on_scrolled), self, 0);
    return self->scroll;
}

static GtkWidget *build_details(PacketView *self)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);

    self->detail_title = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->detail_title), 0);
    gtk_label_set_wrap(GTK_LABEL(self->detail_title), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(self->detail_title), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(self->detail_title), TRUE);
    gtk_widget_set_hexpand(self->detail_title, TRUE);
    GtkWidget *close = gtk_button_new_from_icon_name("window-close-symbolic");
    gtk_widget_set_tooltip_text(close, "Close details");
    gtk_widget_set_valign(close, GTK_ALIGN_START);
    gtk_widget_add_css_class(close, "flat");
    g_signal_connect_swapped(close, "clicked", G_CALLBACK(on_close_details), self);
    gtk_box_append(GTK_BOX(top), self->detail_title);
    gtk_box_append(GTK_BOX(top), close);

    self->hex = gtk_text_view_new();
    gtk_text_view_set_editable(GTK_TEXT_VIEW(self->hex), FALSE);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(self->hex), TRUE);
    gtk_widget_add_css_class(self->hex, "hex");
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->hex);
    gtk_widget_set_size_request(scroll, -1, 130);

    gtk_box_append(GTK_BOX(box), top);
    gtk_box_append(GTK_BOX(box), scroll);
    gtk_widget_add_css_class(box, "panel");
    gtk_widget_add_css_class(box, "details");
    gtk_widget_set_visible(box, FALSE);
    self->details = box;
    return box;
}

static void add_device(const char *name, void *names)
{
    gtk_string_list_append(names, name);
}

static GtkWidget *build_controls(PacketView *self, char error[CAPTURE_ERROR_LEN])
{
    GtkStringList *names = gtk_string_list_new(NULL);
    capture_list_devices(add_device, names, error);

    self->device = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_widget_set_tooltip_text(self->device, "Network interface");
    self->filter = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(self->filter), "Filter: tcp port 443");
    gtk_widget_set_tooltip_text(self->filter, "Capture filter in pcap syntax. Leave empty for everything.");
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->filter), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Capture filter", -1);
    gtk_widget_set_hexpand(self->filter, TRUE);
    g_signal_connect_swapped(self->filter, "activate", G_CALLBACK(on_filter_activated), self);
    g_signal_connect_swapped(self->filter, "changed", G_CALLBACK(on_filter_changed), self);
    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(on_button), self);
    self->clear = gtk_button_new_from_icon_name("user-trash-symbolic");
    gtk_widget_set_tooltip_text(self->clear, "Clear the list");
    gtk_widget_add_css_class(self->clear, "flat");
    gtk_widget_add_css_class(self->clear, "options");
    g_signal_connect_swapped(self->clear, "clicked", G_CALLBACK(clear), self);

    GtkWidget *buttons = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(buttons), self->clear);
    gtk_box_append(GTK_BOX(buttons), self->button);

    self->controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(self->controls, "command-bar");
    gtk_box_append(GTK_BOX(self->controls), self->device);
    gtk_box_append(GTK_BOX(self->controls), self->filter);
    gtk_box_append(GTK_BOX(self->controls), buttons);
    return self->controls;
}

void packet_view_set_narrow(PacketView *self, gboolean narrow)
{
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->controls),
                                   narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_hexpand(self->button, narrow);
    gtk_column_view_column_set_visible(self->time_column, !narrow);
    gtk_column_view_column_set_visible(self->length_column, !narrow);
}

static void packet_view_dispose(GObject *object)
{
    PacketView *self = PACKET_VIEW(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_pointer(&self->capture, capture_stop);
    if (self->selection)
        g_signal_handlers_disconnect_by_data(self->selection, self);
    g_clear_object(&self->selection);
    g_clear_object(&self->rows);
    g_clear_pointer(&self->batch, g_free);
    G_OBJECT_CLASS(packet_view_parent_class)->dispose(object);
}

static void packet_view_class_init(PacketViewClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = packet_view_dispose;
}

static void packet_view_init(PacketView *self)
{
    char error[CAPTURE_ERROR_LEN];
    self->rows = g_list_store_new(PACKET_TYPE_ROW);
    self->batch = g_new(CapturedPacket, BATCH);

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    self->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->stack), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->stack), build_table(self), "table");
    gtk_stack_add_named(GTK_STACK(self->stack), table_permission_page(), "permission");
    gtk_widget_set_vexpand(self->stack, TRUE);

    self->status = gtk_label_new("Ready");
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");

    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(panel, "panel");
    gtk_box_append(GTK_BOX(panel), self->status);
    gtk_box_append(GTK_BOX(panel), self->stack);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_box_append(GTK_BOX(box), build_controls(self, error));
    gtk_box_append(GTK_BOX(box), panel);
    gtk_box_append(GTK_BOX(box), build_details(self));
    adw_bin_set_child(ADW_BIN(self), box);

    set_running(self, FALSE);
    clear(self);
    if (error[0])
        show_message(self, "dialog-warning-symbolic", "No interfaces", error);
}

GtkWidget *packet_view_new(void)
{
    return g_object_new(PACKET_TYPE_VIEW, NULL);
}
