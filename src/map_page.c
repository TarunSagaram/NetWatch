#include "map_page.h"

#include "discover.h"
#include "network_map.h"
#include "scanner.h"
#include "table.h"

#include <errno.h>

/* How often the window picks up results from the search. */
#define REFRESH_MS 100

/* ---- One row of the list ---- */

#define DEVICE_TYPE_ROW (device_row_get_type())
G_DECLARE_FINAL_TYPE(DeviceRow, device_row, DEVICE, ROW, GObject)

struct _DeviceRow {
    GObject parent;
    Device device;
};
G_DEFINE_FINAL_TYPE(DeviceRow, device_row, G_TYPE_OBJECT)

static guint row_changed;

static void device_row_class_init(DeviceRowClass *klass)
{
    (void)klass;
    row_changed = g_signal_new("changed", DEVICE_TYPE_ROW, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                               NULL, G_TYPE_NONE, 0);
}
static void device_row_init(DeviceRow *row) { (void)row; }

/* ---- A search running on its own thread ---- */

typedef struct {
    GThread *thread;
    AddressRange range;
    atomic_bool cancel;

    GMutex lock; /* guards everything below */
    GArray *news; /* Device, not yet shown */
    DiscoverStage stage;
    gboolean finished;
    int error;
} Search;

static void on_device(const Device *device, void *user)
{
    Search *search = user;
    g_mutex_lock(&search->lock);
    g_array_append_val(search->news, *device);
    g_mutex_unlock(&search->lock);
}

static void on_stage(DiscoverStage stage, void *user)
{
    Search *search = user;
    g_mutex_lock(&search->lock);
    search->stage = stage;
    g_mutex_unlock(&search->lock);
}

static gpointer search_thread(gpointer data)
{
    Search *search = data;
    const DiscoverEvents events = { on_device, on_stage, search };
    int error = discover_run(&search->range, &events, &search->cancel);
    g_mutex_lock(&search->lock);
    search->error = error;
    search->finished = TRUE;
    g_mutex_unlock(&search->lock);
    return NULL;
}

static Search *search_start(const AddressRange *range)
{
    Search *search = g_new0(Search, 1);
    search->range = *range;
    search->news = g_array_new(FALSE, FALSE, sizeof(Device));
    g_mutex_init(&search->lock);
    search->thread = g_thread_new("discover", search_thread, search);
    return search;
}

static void search_free(Search *search)
{
    atomic_store(&search->cancel, true);
    g_thread_join(search->thread);
    g_array_unref(search->news);
    g_mutex_clear(&search->lock);
    g_free(search);
}

/* ---- The page ---- */

struct _MapPage {
    AdwBin parent;

    GtkWidget *scroll, *bar, *body, *side;
    GtkWidget *range, *button;
    GtkWidget *headline, *status, *time, *views, *empty, *map;
    GtkWidget *panels, *details, *list;
    GtkColumnViewColumn *maker;
    GListStore *rows; /* DeviceRow, by address */
    guint32 shown;    /* the device in the details, or 0 */
    gboolean narrow;

    Search *search;
    guint refresh_id;
    gint64 started_us;
};
G_DEFINE_FINAL_TYPE(MapPage, map_page, ADW_TYPE_BIN)

static guint scan_device;

static void set_running(MapPage *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Find devices");
    if (running)
        gtk_widget_add_css_class(self->button, "stop");
    else
        gtk_widget_remove_css_class(self->button, "stop");
    gtk_widget_set_sensitive(self->range, !running);
    gtk_widget_set_sensitive(self->button, TRUE);
}

static void show_headline(MapPage *self, const char *otherwise)
{
    guint n = g_list_model_get_n_items(G_LIST_MODEL(self->rows));
    char *text = n > 0 ? g_strdup_printf("%u device%s", n, n == 1 ? "" : "s")
                       : g_strdup(otherwise);
    gtk_label_set_text(GTK_LABEL(self->headline), text);
    g_free(text);
}

/* ---- One device in detail ---- */

static const char *kind_text(DeviceKind kind)
{
    static const char *const texts[] = {
        [KIND_UNKNOWN] = "Device", [KIND_SELF] = "This computer", [KIND_ROUTER] = "Your router",
        [KIND_PRINTER] = "Probably a printer", [KIND_CAMERA] = "Probably a camera",
        [KIND_TV] = "Probably a TV or streaming stick",
        [KIND_PHONE] = "Probably a phone or tablet", [KIND_COMPUTER] = "Probably a computer",
    };
    return texts[kind];
}

static GtkWidget *add_label(GtkWidget *box, const char *text, const char *css_class)
{
    GtkWidget *label = gtk_label_new(text);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    if (css_class)
        gtk_widget_add_css_class(label, css_class);
    gtk_box_append(GTK_BOX(box), label);
    return label;
}

static void add_fact(GtkWidget *box, const char *name, const char *value)
{
    GtkWidget *fact = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(add_label(fact, name, "caption"), "dim-label");
    gtk_label_set_selectable(GTK_LABEL(add_label(fact, value, NULL)), TRUE);
    gtk_box_append(GTK_BOX(box), fact);
}

static void on_scan_device(GtkButton *button, MapPage *self)
{
    (void)button;
    char address[LAN_ADDRESS_LEN];
    lan_address_text(self->shown, address);
    g_signal_emit(self, scan_device, 0, address);
}

static GtkWidget *device_view(MapPage *self, const Device *device)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    char address[LAN_ADDRESS_LEN], buffer[LAN_ADDRESS_LEN], text[64];
    const uint8_t *m = device->mac;

    lan_address_text(device->address, address);
    add_label(box, device_label(device, buffer), "stat-value");
    add_label(box, kind_text(device_kind(device)), "dim-label");
    add_fact(box, "Address", address);
    if (device->has_mac) {
        g_snprintf(text, sizeof text, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3],
                   m[4], m[5]);
        add_fact(box, "Hardware address", text);
        add_fact(box, "Maker", device->maker[0] ? device->maker
                 : lan_mac_is_random(m) ? "Hidden: the device uses a made-up hardware address"
                 : "Not in the list of makers");
    } else {
        add_fact(box, "Maker", "Can't be seen from here");
    }

    add_label(box, "Open ports", "panel-title");
    if (device->n_open == 0)
        add_label(box, self->search ? "None found so far." : "None of the 19 most telling ports "
                  "is open.", "dim-label");
    for (unsigned i = 0; i < device->n_open; i++) {
        char service[48];
        scan_service_name(device->open[i], service, sizeof service);
        GtkWidget *port = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        g_snprintf(text, sizeof text, "%u", device->open[i]);
        add_label(port, text, "port");
        add_label(port, service[0] ? service : "unknown", "dim-label");
        gtk_box_append(GTK_BOX(box), port);
    }

    GtkWidget *button = gtk_button_new_with_label("Scan this device");
    gtk_widget_add_css_class(button, "pill");
    gtk_widget_set_halign(button, GTK_ALIGN_START);
    gtk_widget_set_margin_top(button, 6);
    gtk_widget_set_tooltip_text(button, "Check its ports and known flaws on the Scanner page");
    g_signal_connect(button, "clicked", G_CALLBACK(on_scan_device), self);
    gtk_box_append(GTK_BOX(box), button);
    return box;
}

static DeviceRow *find_row(MapPage *self, guint32 address, guint *at)
{
    GListModel *model = G_LIST_MODEL(self->rows);
    guint n = g_list_model_get_n_items(model);
    for (*at = 0; *at < n; (*at)++) {
        DeviceRow *row = g_list_model_get_item(model, *at);
        g_object_unref(row); /* the store keeps it */
        if (row->device.address == address)
            return row;
        if (row->device.address > address)
            return NULL;
    }
    return NULL;
}

static void show_details(MapPage *self)
{
    guint at;
    DeviceRow *row = find_row(self, self->shown, &at);
    if (row)
        gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(self->details),
                                      device_view(self, &row->device));
}

static void choose(MapPage *self, guint32 address)
{
    self->shown = address;
    network_map_choose(NETWORK_MAP(self->map), address);
    if (address)
        show_details(self);
    gtk_stack_set_visible_child_name(GTK_STACK(self->panels), address ? "details" : "list");
    if (address && self->narrow) /* they are below the map, out of sight */
        gtk_viewport_scroll_to(
            GTK_VIEWPORT(gtk_scrolled_window_get_child(GTK_SCROLLED_WINDOW(self->scroll))),
            self->side, NULL);
}

static void on_back(MapPage *self)
{
    choose(self, 0);
}

static void on_device_chosen(MapPage *self, guint address)
{
    choose(self, address);
}

static void on_row_activated(GtkColumnView *view, guint position, MapPage *self)
{
    DeviceRow *row = g_list_model_get_item(G_LIST_MODEL(gtk_column_view_get_model(view)),
                                           position);
    choose(self, row->device.address);
    g_object_unref(row);
}

/* ---- Following a search ---- */

static void put_device(MapPage *self, const Device *device)
{
    guint at;
    DeviceRow *row = find_row(self, device->address, &at);
    if (row) {
        row->device = *device;
        g_signal_emit(row, row_changed, 0);
    } else {
        row = g_object_new(DEVICE_TYPE_ROW, NULL);
        row->device = *device;
        g_list_store_insert(self->rows, at, row);
        g_object_unref(row);
    }
    network_map_put(NETWORK_MAP(self->map), device);
    gtk_stack_set_visible_child_name(GTK_STACK(self->views), "map");
}

static void finish(MapPage *self)
{
    Search *search = g_steal_pointer(&self->search);
    gboolean stopped = atomic_load(&search->cancel);
    int error = search->error;
    search_free(search);
    set_running(self, FALSE);
    self->refresh_id = 0;

    char *failure = error == -ENETUNREACH ? g_strdup("This computer has no route to that network.")
                  : error ? g_strdup_printf("The search failed: %s", g_strerror(-error)) : NULL;
    show_headline(self, failure ? "Search failed" : stopped ? "Stopped" : "None found");
    gtk_label_set_text(GTK_LABEL(self->status),
                       failure ? failure
                       : stopped ? "Stopped early, so devices or details can be missing."
                                 : "Choose a device for details.");
    if (g_list_model_get_n_items(G_LIST_MODEL(self->rows)) == 0)
        table_set_status(ADW_STATUS_PAGE(self->empty), "network-workgroup-symbolic",
                         failure ? "Search failed" : "No devices found",
                         failure ? failure : "Nothing in this range answered.");
    g_free(failure);
    if (self->shown)
        show_details(self);
}

static gboolean refresh(gpointer data)
{
    static const char *const stages[] = {
        [STAGE_LOOKING] = "Trying every address…",
        [STAGE_WAITING] = "Waiting for quiet devices…",
        [STAGE_NAMES] = "Asking the devices for their names…",
        [STAGE_PORTS] = "Checking 19 ports on each device…",
    };
    MapPage *self = data;
    Search *search = self->search;

    g_mutex_lock(&search->lock);
    GArray *news = search->news;
    search->news = g_array_new(FALSE, FALSE, sizeof(Device));
    DiscoverStage stage = search->stage;
    gboolean finished = search->finished;
    g_mutex_unlock(&search->lock);

    gboolean shown_changed = FALSE;
    for (guint i = 0; i < news->len; i++) {
        const Device *device = &g_array_index(news, Device, i);
        put_device(self, device);
        shown_changed |= device->address == self->shown;
    }
    g_array_unref(news);
    if (shown_changed)
        show_details(self);

    char *time = g_strdup_printf("%.1f s", (g_get_monotonic_time() - self->started_us) / 1e6);
    gtk_label_set_text(GTK_LABEL(self->time), time);
    g_free(time);
    if (finished) {
        finish(self);
        return G_SOURCE_REMOVE;
    }
    show_headline(self, "Searching");
    if (!atomic_load(&search->cancel))
        gtk_label_set_text(GTK_LABEL(self->status), stages[stage]);
    return G_SOURCE_CONTINUE;
}

static void start(MapPage *self)
{
    char *text = g_strstrip(g_strdup(gtk_editable_get_text(GTK_EDITABLE(self->range))));
    AddressRange range;
    const char *wrong = lan_parse_range(text, &range);
    g_free(text);
    if (wrong) {
        gtk_label_set_text(GTK_LABEL(self->status), wrong);
        gtk_widget_grab_focus(self->range);
        return;
    }
    choose(self, 0);
    g_list_store_remove_all(self->rows);
    network_map_clear(NETWORK_MAP(self->map));
    table_set_status(ADW_STATUS_PAGE(self->empty), "network-workgroup-symbolic",
                     "Looking around", "Devices appear here as they answer.");
    gtk_stack_set_visible_child_name(GTK_STACK(self->views), "empty");
    set_running(self, TRUE);
    self->started_us = g_get_monotonic_time();
    self->search = search_start(&range);
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
    show_headline(self, "Searching");
}

static void on_button(MapPage *self)
{
    if (!self->search) {
        start(self);
        return;
    }
    atomic_store(&self->search->cancel, true);
    gtk_widget_set_sensitive(self->button, FALSE);
    gtk_label_set_text(GTK_LABEL(self->status), "Stopping…");
}

static void on_range_activated(MapPage *self)
{
    if (!self->search)
        start(self);
}

/* ---- The list ---- */

static void name_text(gpointer item, char *text, gsize size)
{
    char buffer[LAN_ADDRESS_LEN];
    g_strlcpy(text, device_label(&DEVICE_ROW(item)->device, buffer), size);
}

static void maker_text(gpointer item, char *text, gsize size)
{
    const Device *device = &DEVICE_ROW(item)->device;
    g_strlcpy(text, device->is_self ? "This computer" : device->maker[0] ? device->maker : "–",
              size);
}

static const char *maker_color(gpointer item)
{
    (void)item;
    return "dim-label";
}

static void ports_text(gpointer item, char *text, gsize size)
{
    const Device *device = &DEVICE_ROW(item)->device;
    gsize used = 0;
    text[0] = '\0';
    if (device->n_open == 0)
        g_strlcpy(text, "–", size);
    for (unsigned i = 0; i < device->n_open && i < 3 && used < size; i++)
        used += (gsize)g_snprintf(text + used, size - used, "%s%u", i ? ", " : "",
                                  device->open[i]);
    if (device->n_open > 3 && used < size)
        g_snprintf(text + used, size - used, " +%u", device->n_open - 3);
}

static const char *ports_color(gpointer item)
{
    return DEVICE_ROW(item)->device.n_open > 0 ? "result-open" : "dim-label";
}

static GtkWidget *build_list(MapPage *self)
{
    static const TableColumn NAME = { "Device", name_text, NULL, NULL, TRUE };
    static const TableColumn MAKER = { "Maker", maker_text, maker_color, NULL, TRUE };
    static const TableColumn PORTS = { "Open ports", ports_text, ports_color, NULL, FALSE };

    GtkSelectionModel *selection = GTK_SELECTION_MODEL(
        gtk_no_selection_new(g_object_ref(G_LIST_MODEL(self->rows))));
    self->list = gtk_column_view_new(selection);
    GtkColumnView *view = GTK_COLUMN_VIEW(self->list);
    gtk_widget_add_css_class(self->list, "results");
    table_add_column(view, &NAME);
    self->maker = table_add_column(view, &MAKER);
    table_add_column(view, &PORTS);
    gtk_column_view_set_single_click_activate(view, TRUE);
    g_signal_connect(view, "activate", G_CALLBACK(on_row_activated), self);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->list);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(scroll, TRUE);
    gtk_widget_set_size_request(scroll, -1, 260);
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

static GtkWidget *build_command_bar(MapPage *self)
{
    char suggestion[32] = "";
    lan_suggest(suggestion, sizeof suggestion);

    self->bar = box_new(GTK_ORIENTATION_HORIZONTAL, 10, "command-bar");
    self->range = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(self->range), "Network, such as 192.168.1.0/24");
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->range), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Network to search", -1);
    gtk_editable_set_text(GTK_EDITABLE(self->range), suggestion);
    gtk_widget_set_hexpand(self->range, TRUE);
    g_signal_connect_swapped(self->range, "activate", G_CALLBACK(on_range_activated), self);
    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(on_button), self);
    gtk_box_append(GTK_BOX(self->bar), self->range);
    gtk_box_append(GTK_BOX(self->bar), self->button);
    return self->bar;
}

static GtkWidget *build_map_panel(MapPage *self)
{
    GtkWidget *panel = box_new(GTK_ORIENTATION_VERTICAL, 4, "panel");
    GtkWidget *top = box_new(GTK_ORIENTATION_HORIZONTAL, 10, NULL);
    self->headline = add_label(top, "Ready", "headline");
    gtk_label_set_wrap(GTK_LABEL(self->headline), FALSE);
    gtk_label_set_ellipsize(GTK_LABEL(self->headline), PANGO_ELLIPSIZE_END);
    gtk_widget_set_hexpand(self->headline, TRUE);
    self->time = add_label(top, "–", "stat-value");
    gtk_label_set_wrap(GTK_LABEL(self->time), FALSE);
    gtk_box_append(GTK_BOX(panel), top);
    self->status = add_label(panel, "Finds what is connected to a network.", "dim-label");

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    table_set_status(ADW_STATUS_PAGE(self->empty), "network-workgroup-symbolic",
                     "Who is on this network?",
                     "NetWatch tries every address, then asks the devices it finds for their "
                     "names and checks 19 ports on each.");
    self->map = network_map_new();
    g_signal_connect_swapped(self->map, "device-chosen", G_CALLBACK(on_device_chosen), self);

    self->views = gtk_stack_new();
    gtk_stack_set_vhomogeneous(GTK_STACK(self->views), FALSE);
    gtk_stack_add_named(GTK_STACK(self->views), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->views), self->map, "map");
    gtk_widget_set_vexpand(self->views, TRUE);
    gtk_widget_set_hexpand(self->views, TRUE);
    gtk_widget_set_margin_top(self->views, 14);
    gtk_box_append(GTK_BOX(panel), self->views);

    if (lan_is_behind_windows()) {
        GtkWidget *hint =
            add_label(panel, "NetWatch runs in Linux inside Windows, which has a small network of "
                             "its own. You can try your home network by entering its address, "
                             "often 192.168.1.0/24 or 192.168.0.0/24, but makers and quiet "
                             "devices can't be seen from here.", "caption");
        gtk_widget_add_css_class(hint, "dim-label");
    }
    return panel;
}

static GtkWidget *build_side_panel(MapPage *self)
{
    GtkWidget *list = box_new(GTK_ORIENTATION_VERTICAL, 10, NULL);
    add_label(list, "Devices", "panel-title");
    gtk_box_append(GTK_BOX(list), build_list(self));
    gtk_widget_add_css_class(add_label(list, "Only search networks you own or have permission to "
                                       "test.", "caption"), "dim-label");

    GtkWidget *top = box_new(GTK_ORIENTATION_HORIZONTAL, 6, NULL);
    GtkWidget *back = gtk_button_new_from_icon_name("go-previous-symbolic");
    gtk_widget_add_css_class(back, "flat");
    gtk_widget_set_tooltip_text(back, "Back to all devices");
    g_signal_connect_swapped(back, "clicked", G_CALLBACK(on_back), self);
    gtk_box_append(GTK_BOX(top), back);
    add_label(top, "Device", "panel-title");
    self->details = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(self->details), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(self->details, TRUE);
    gtk_widget_set_size_request(self->details, -1, 360);
    GtkWidget *device = box_new(GTK_ORIENTATION_VERTICAL, 10, NULL);
    gtk_box_append(GTK_BOX(device), top);
    gtk_box_append(GTK_BOX(device), self->details);

    self->panels = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(self->panels),
                                  GTK_STACK_TRANSITION_TYPE_SLIDE_LEFT_RIGHT);
    gtk_stack_add_named(GTK_STACK(self->panels), list, "list");
    gtk_stack_add_named(GTK_STACK(self->panels), device, "details");
    self->side = box_new(GTK_ORIENTATION_VERTICAL, 0, "panel");
    gtk_box_append(GTK_BOX(self->side), self->panels);
    return self->side;
}

void map_page_set_narrow(MapPage *self, gboolean narrow)
{
    GtkOrientation direction = narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL;
    self->narrow = narrow;
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->bar), direction);
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->body), direction);
    gtk_widget_set_size_request(self->side, narrow ? -1 : 420, -1);
    gtk_column_view_column_set_visible(self->maker, !narrow); /* also in the details */
}

static void map_page_dispose(GObject *object)
{
    MapPage *self = MAP_PAGE(object);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_pointer(&self->search, search_free);
    g_clear_object(&self->rows);
    G_OBJECT_CLASS(map_page_parent_class)->dispose(object);
}

static void map_page_class_init(MapPageClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = map_page_dispose;
    scan_device = g_signal_new("scan-device", MAP_TYPE_PAGE, G_SIGNAL_RUN_LAST, 0, NULL, NULL,
                               NULL, G_TYPE_NONE, 1, G_TYPE_STRING);
}

static void map_page_init(MapPage *self)
{
    self->rows = g_list_store_new(DEVICE_TYPE_ROW);
    GtkWidget *content = box_new(GTK_ORIENTATION_VERTICAL, 14, NULL);
    gtk_widget_set_margin_top(content, 4);
    gtk_widget_set_margin_bottom(content, 16);
    gtk_widget_set_margin_start(content, 16);
    gtk_widget_set_margin_end(content, 16);
    gtk_box_append(GTK_BOX(content), build_command_bar(self));
    self->body = box_new(GTK_ORIENTATION_HORIZONTAL, 14, NULL);
    gtk_box_append(GTK_BOX(self->body), build_map_panel(self));
    gtk_box_append(GTK_BOX(self->body), build_side_panel(self));
    gtk_box_append(GTK_BOX(content), self->body);

    self->scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(self->scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(self->scroll), content);
    adw_bin_set_child(ADW_BIN(self), self->scroll);
    set_running(self, FALSE);
    map_page_set_narrow(self, FALSE);
}

GtkWidget *map_page_new(void)
{
    return g_object_new(MAP_TYPE_PAGE, NULL);
}
