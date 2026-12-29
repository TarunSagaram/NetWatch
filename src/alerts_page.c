#include "alerts_page.h"

#include <string.h>

#include "attack_watch.h"
#include "capture.h"
#include "lan.h"
#include "router.h"
#include "rules_view.h"
#include "search_traffic.h"
#include "table.h"

#define REFRESH_MS 250
#define ROUTER_CHECK_S 1
#define ONGOING_S 3            /* an attack this recent is still happening */
#define OWN_SCAN_GRACE_S 2     /* a finished scan's or search's last packets may show up late */

/* One alert on screen. */
typedef struct {
    unsigned id;
    gboolean own; /* our own scanner did it */
    GtkWidget *card, *title, *detail, *time;
} Card;

struct _AlertsPage {
    AdwBin parent;

    GtkWidget *controls, *device, *hint, *button, *clear;
    GtkWidget *headline, *status, *stack, *empty, *list, *rules;
    AdwViewStackPage *tab; /* not owned: the window's stack outlives this page */
    GPtrArray *cards;      /* Card, oldest first */
    unsigned seen_id;      /* the newest alert the user has had on screen */

    Capture *capture;
    Router router;
    guint refresh_id, router_id;
    guint rule_count;

    char *own_target; /* what our scanner is scanning, or NULL */
    gint64 own_until; /* when that stops counting; 0 while it is at it */

    GMutex lock; /* the capture thread also uses the watch */
    AttackWatch *watch;
    SearchTraffic search; /* what the map is searching */
    gint64 search_until;  /* like own_until */
};
G_DEFINE_FINAL_TYPE(AlertsPage, alerts_page, ADW_TYPE_BIN)

/* Runs on the capture thread. */
static void on_packet(const CapturedPacket *packet, void *user)
{
    AlertsPage *self = user;
    g_mutex_lock(&self->lock);
    attack_watch_packet(self->watch, &packet->info, packet->data, packet->time);
    g_mutex_unlock(&self->lock);
}

/* ---- Telling our own scans and searches apart ---- */

static gboolean is_own_scan(AlertsPage *self, const Alert *alert)
{
    if (!self->own_target ||
        (self->own_until != 0 && g_get_monotonic_time() >= self->own_until))
        return FALSE;
    if (strcmp(alert->target, self->own_target) == 0 && lan_is_own_address(alert->source))
        return alert->kind == ALERT_SCAN || alert->kind == ALERT_RULE;
    /* A rule can also match what the scanned machine answers. */
    return alert->kind == ALERT_RULE && strcmp(alert->source, self->own_target) == 0 &&
           lan_is_own_address(alert->target);
}

static void on_scan_started(AlertsPage *self, const char *address, guint first, guint last)
{
    (void)first;
    (void)last;
    g_free(self->own_target);
    self->own_target = g_strdup(address);
    /* A link-local address can end in "%eth0"; packets do not carry that part. */
    char *scope = strchr(self->own_target, '%');
    if (scope)
        *scope = '\0';
    self->own_until = 0;
}

static void on_ports_asked(AlertsPage *self)
{
    self->own_until = g_get_monotonic_time() + OWN_SCAN_GRACE_S * G_USEC_PER_SEC;
}

static void on_scan_finished(AlertsPage *self, ScannerPage *scanner)
{
    /* Asking many open ports what they run looks like a scan too. */
    if (!scanner_page_is_asking(scanner))
        on_ports_asked(self);
}

void alerts_page_follow_scans(AlertsPage *self, ScannerPage *scanner)
{
    g_signal_connect_object(scanner, "scan-started", G_CALLBACK(on_scan_started), self,
                            G_CONNECT_SWAPPED);
    g_signal_connect_object(scanner, "scan-finished", G_CALLBACK(on_scan_finished), self,
                            G_CONNECT_SWAPPED);
    g_signal_connect_object(scanner, "ports-asked", G_CALLBACK(on_ports_asked), self,
                            G_CONNECT_SWAPPED);
}

/* Runs on the capture thread, inside attack_watch_packet() and so with the lock. */
static bool is_own_search(const PacketInfo *info, const uint8_t *data, void *user)
{
    AlertsPage *self = user;
    return (self->search_until == 0 || g_get_monotonic_time() < self->search_until) &&
           search_traffic_has(&self->search, info, data);
}

static void on_search_started(AlertsPage *self, guint first, guint last)
{
    SearchTraffic search;
    search_traffic_begin(&search, &(AddressRange){ first, last });
    g_mutex_lock(&self->lock);
    self->search = search;
    self->search_until = 0;
    attack_watch_set_search(self->watch, is_own_search, self);
    g_mutex_unlock(&self->lock);
}

static void on_search_finished(AlertsPage *self)
{
    g_mutex_lock(&self->lock);
    self->search_until = g_get_monotonic_time() + OWN_SCAN_GRACE_S * G_USEC_PER_SEC;
    g_mutex_unlock(&self->lock);
}

void alerts_page_follow_searches(AlertsPage *self, MapPage *map)
{
    g_signal_connect_object(map, "search-started", G_CALLBACK(on_search_started), self,
                            G_CONNECT_SWAPPED);
    g_signal_connect_object(map, "search-finished", G_CALLBACK(on_search_finished), self,
                            G_CONNECT_SWAPPED);
}

/* ---- Cards ---- */

static GtkWidget *wrapped_label(const char *css_class)
{
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    if (css_class)
        gtk_widget_add_css_class(label, css_class);
    return label;
}

static Card *add_card(AlertsPage *self, const Alert *alert)
{
    static const char *const icons[ALERT_KINDS] = {
        [ALERT_SCAN] = "system-search-symbolic",
        [ALERT_FLOOD] = "network-transmit-receive-symbolic",
        [ALERT_ROUTER] = "network-wired-symbolic",
        [ALERT_RULE] = "dialog-warning-symbolic",
    };
    Card *card = g_new0(Card, 1);
    card->id = alert->id;
    card->own = alert->by_search || is_own_scan(self, alert);

    GtkWidget *icon = gtk_image_new_from_icon_name(icons[alert->kind]);
    gtk_widget_add_css_class(icon, "alert-icon");
    gtk_widget_set_valign(icon, GTK_ALIGN_START);
    card->title = wrapped_label("panel-title");
    card->detail = wrapped_label(NULL);
    gtk_label_set_selectable(GTK_LABEL(card->detail), TRUE); /* to copy an address */
    card->time = wrapped_label("alert-time");

    GtkWidget *text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_set_hexpand(text, TRUE);
    gtk_box_append(GTK_BOX(text), card->title);
    gtk_box_append(GTK_BOX(text), card->detail);
    gtk_box_append(GTK_BOX(text), card->time);

    card->card = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_widget_add_css_class(card->card, "alert-card");
    if (card->own)
        gtk_widget_add_css_class(card->card, "own");
    gtk_box_append(GTK_BOX(card->card), icon);
    gtk_box_append(GTK_BOX(card->card), text);
    gtk_box_prepend(GTK_BOX(self->list), card->card); /* newest on top */
    g_ptr_array_add(self->cards, card);
    return card;
}

static void update_card(AlertsPage *self, Card *card, const Alert *alert, gint64 now)
{
    char text[512];
    long lasted = (long)(alert->last.tv_sec - alert->first.tv_sec);
    gboolean ongoing = self->capture && now - alert->last.tv_sec <= ONGOING_S;

    if (card->own && alert->kind == ALERT_SCAN) {
        gtk_label_set_text(GTK_LABEL(card->title), "Your own port scan");
        g_snprintf(text, sizeof text,
                   "NetWatch's scanner tried %lu different ports on %s. Someone else doing this "
                   "would show up here as an attack.", alert->count, alert->target);
    } else {
        alert_title(alert, text, sizeof text);
        gtk_label_set_text(GTK_LABEL(card->title), text);
        alert_detail(alert, text, sizeof text);
        if (card->own && !alert->by_search)
            g_strlcat(text, " NetWatch's own scan set this off.", sizeof text);
    }
    gtk_label_set_text(GTK_LABEL(card->detail), text);

    GDateTime *when = g_date_time_new_from_unix_local(alert->first.tv_sec);
    char *clock = when ? g_date_time_format(when, "%H:%M:%S") : g_strdup("?");
    if (ongoing)
        g_snprintf(text, sizeof text, "Happening now, since %s", clock);
    else if (lasted < 1)
        g_snprintf(text, sizeof text, "%s, over within a second", clock);
    else
        g_snprintf(text, sizeof text, "%s, lasted %ld s", clock, lasted);
    gtk_label_set_text(GTK_LABEL(card->time), text);
    if (ongoing)
        gtk_widget_add_css_class(card->card, "ongoing");
    else
        gtk_widget_remove_css_class(card->card, "ongoing");
    g_free(clock);
    g_clear_pointer(&when, g_date_time_unref);
}

static void remove_oldest_card(AlertsPage *self)
{
    Card *card = g_ptr_array_index(self->cards, 0);
    gtk_box_remove(GTK_BOX(self->list), card->card);
    g_ptr_array_remove_index(self->cards, 0);
}

/* ---- The page ---- */

static void show_message(AlertsPage *self, const char *icon, const char *title, const char *text)
{
    table_set_status(ADW_STATUS_PAGE(self->empty), icon, title, text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "empty");
}

static void show_empty(AlertsPage *self)
{
    if (self->capture)
        show_message(self, "network-receive-symbolic", "Nothing suspicious",
                     "Leave this running and use the other pages. New alerts are counted on this "
                     "page's tab.");
    else
        show_message(self, "channel-secure-symbolic", "Ready to watch",
                     self->rule_count
                         ? "NetWatch looks for port scans, floods of connections, a device "
                           "pretending to be your router, and whatever your own rules describe."
                         : "NetWatch looks for port scans, floods of connections, and a device "
                           "pretending to be your router. Add your own under Rules.");
}

static void set_summary(AlertsPage *self, unsigned attacks)
{
    char *text = attacks ? g_strdup_printf("%u alert%s", attacks, attacks == 1 ? "" : "s")
                         : g_strdup(self->capture ? "All quiet" : "Not watching");
    gtk_label_set_text(GTK_LABEL(self->headline), text);
    g_free(text);
    if (attacks)
        gtk_widget_add_css_class(self->headline, "found");
    else
        gtk_widget_remove_css_class(self->headline, "found");
}

static void set_status(AlertsPage *self, CaptureStats stats)
{
    GString *text = g_string_new(self->capture ? "Watching" : "Stopped");
    if (self->router.address[0])
        g_string_append_printf(text, " · your router is %s", self->router.address);
    else
        g_string_append(text, " · no router found");
    if (self->rule_count)
        g_string_append_printf(text, " · %u rule%s of your own", self->rule_count,
                               self->rule_count == 1 ? "" : "s");
    if (stats.dropped)
        g_string_append_printf(text, " · %lu packets missed", stats.dropped);
    gtk_label_set_text(GTK_LABEL(self->status), text->str);
    g_string_free(text, TRUE);
}

static void set_badge(AlertsPage *self, unsigned unseen)
{
    if (!self->tab)
        return;
    adw_view_stack_page_set_badge_number(self->tab, unseen);
    adw_view_stack_page_set_needs_attention(self->tab, unseen > 0);
}

/* Brings the screen in line with the watch. */
static void collect(AlertsPage *self)
{
    g_mutex_lock(&self->lock);
    size_t n = attack_watch_count(self->watch);
    Alert *alerts = g_new(Alert, n);
    for (size_t i = 0; i < n; i++)
        alerts[i] = *attack_watch_alert(self->watch, i);
    g_mutex_unlock(&self->lock);

    /* Both lists are oldest first, and only ever lose their oldest. */
    while (self->cards->len > 0 &&
           (n == 0 || ((Card *)g_ptr_array_index(self->cards, 0))->id < alerts[0].id))
        remove_oldest_card(self);

    gint64 now = g_get_real_time() / G_USEC_PER_SEC;
    gboolean visible = gtk_widget_get_mapped(self->stack);
    unsigned attacks = 0, unseen = 0;
    for (size_t i = 0; i < n; i++) {
        Card *card = i < self->cards->len ? g_ptr_array_index(self->cards, i)
                                          : add_card(self, &alerts[i]);
        update_card(self, card, &alerts[i], now);
        attacks += !card->own;
        if (visible)
            self->seen_id = MAX(self->seen_id, card->id);
        unseen += !card->own && card->id > self->seen_id;
    }
    g_free(alerts);

    if (n > 0)
        gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "alerts");
    gtk_widget_set_sensitive(self->clear, n > 0);
    set_summary(self, attacks);
    set_badge(self, unseen);
}

static void set_running(AlertsPage *self, gboolean running)
{
    gtk_button_set_label(GTK_BUTTON(self->button), running ? "Stop" : "Watch");
    if (running)
        gtk_widget_add_css_class(self->button, "stop");
    else
        gtk_widget_remove_css_class(self->button, "stop");
    gtk_widget_set_sensitive(self->device, !running);
}

static void stop(AlertsPage *self)
{
    CaptureStats stats = capture_stats(self->capture);
    g_clear_pointer(&self->capture, capture_stop);
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_handle_id(&self->router_id, g_source_remove);
    set_running(self, FALSE);
    collect(self);
    set_status(self, stats);
    if (self->cards->len == 0)
        show_empty(self);
}

static gboolean refresh(gpointer data)
{
    AlertsPage *self = data;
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

static void use_router(AlertsPage *self, const Router *router)
{
    self->router = *router;
    g_mutex_lock(&self->lock);
    attack_watch_set_router(self->watch, router->address[0] ? router->address : NULL,
                            router->has_mac ? router->mac : NULL);
    g_mutex_unlock(&self->lock);
}

/* After moving to another network, the old router's identity means nothing. The
 * hardware address is not compared: the system may already believe the impostor. */
static gboolean check_router(gpointer data)
{
    AlertsPage *self = data;
    Router router;

    router_find(&router);
    if (strcmp(router.address, self->router.address) || strcmp(router.device, self->router.device))
        use_router(self, &router);
    return G_SOURCE_CONTINUE;
}

static void start(AlertsPage *self)
{
    char error[CAPTURE_ERROR_LEN], filter[ATTACK_FILTER_LEN];
    Router router;
    GtkStringObject *item = gtk_drop_down_get_selected_item(GTK_DROP_DOWN(self->device));

    if (!item)
        return;
    router_find(&router);
    use_router(self, &router);
    attack_watch_filter(self->watch, filter); /* nothing is capturing, so no lock */
    switch (capture_start(gtk_string_object_get_string(item), filter, on_packet, self,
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
    show_empty(self);
    collect(self);
    set_status(self, (CaptureStats){0});
    self->refresh_id = g_timeout_add(REFRESH_MS, refresh, self);
    self->router_id = g_timeout_add_seconds(ROUTER_CHECK_S, check_router, self);
}

static void on_button(AlertsPage *self)
{
    if (self->capture)
        stop(self);
    else
        start(self);
}

static void use_rules(AlertsPage *self)
{
    RuleSet *rules = rules_view_read(RULES_VIEW(self->rules));
    self->rule_count = (guint)rules_count(rules);
    g_mutex_lock(&self->lock);
    attack_watch_set_rules(self->watch, rules);
    g_mutex_unlock(&self->lock);
}

static void on_rules_saved(AlertsPage *self)
{
    gboolean watching = self->capture != NULL;
    if (watching) /* other rules can need other packets */
        stop(self);
    use_rules(self);
    if (watching)
        start(self);
    else if (self->cards->len == 0)
        show_empty(self);
}

static void on_clear(AlertsPage *self)
{
    g_mutex_lock(&self->lock);
    attack_watch_clear(self->watch);
    g_mutex_unlock(&self->lock);
    collect(self);
    show_empty(self);
}

void alerts_page_set_tab(AlertsPage *self, AdwViewStackPage *tab)
{
    self->tab = tab;
}

void alerts_page_set_narrow(AlertsPage *self, gboolean narrow)
{
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->controls),
                                   narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_visible(self->hint, !narrow);
    gtk_widget_set_hexpand(self->button, narrow);
    rules_view_set_narrow(RULES_VIEW(self->rules), narrow);
}

/* ---- Layout ---- */

static void add_device(const char *name, void *names)
{
    gtk_string_list_append(names, name);
}

static GtkWidget *build_controls(AlertsPage *self, char error[CAPTURE_ERROR_LEN])
{
    GtkStringList *names = gtk_string_list_new(NULL);
    capture_list_devices(add_device, names, error);

    self->device = gtk_drop_down_new(G_LIST_MODEL(names), NULL);
    gtk_widget_set_tooltip_text(self->device, "Network interface");
    for (guint i = 0; i < g_list_model_get_n_items(G_LIST_MODEL(names)); i++)
        if (strcmp(gtk_string_list_get_string(names, i), "any") == 0)
            gtk_drop_down_set_selected(GTK_DROP_DOWN(self->device), i);

    self->hint = gtk_label_new("Warns you when this computer is attacked");
    gtk_label_set_xalign(GTK_LABEL(self->hint), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->hint), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->hint, "dim-label");
    gtk_widget_set_hexpand(self->hint, TRUE);

    self->button = gtk_button_new();
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(on_button), self);
    self->clear = gtk_button_new_from_icon_name("user-trash-symbolic");
    gtk_widget_set_tooltip_text(self->clear, "Clear the alerts");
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
    gtk_box_append(GTK_BOX(self->controls), self->hint);
    gtk_box_append(GTK_BOX(self->controls), buttons);
    return self->controls;
}

static void alerts_page_dispose(GObject *object)
{
    AlertsPage *self = ALERTS_PAGE(object);
    self->tab = NULL;
    g_clear_handle_id(&self->refresh_id, g_source_remove);
    g_clear_handle_id(&self->router_id, g_source_remove);
    g_clear_pointer(&self->capture, capture_stop);
    G_OBJECT_CLASS(alerts_page_parent_class)->dispose(object);
}

static void alerts_page_finalize(GObject *object)
{
    AlertsPage *self = ALERTS_PAGE(object);
    g_ptr_array_unref(self->cards);
    attack_watch_free(self->watch);
    g_free(self->own_target);
    g_mutex_clear(&self->lock);
    G_OBJECT_CLASS(alerts_page_parent_class)->finalize(object);
}

static void alerts_page_class_init(AlertsPageClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = alerts_page_dispose;
    G_OBJECT_CLASS(klass)->finalize = alerts_page_finalize;
}

static void alerts_page_init(AlertsPage *self)
{
    char error[CAPTURE_ERROR_LEN];

    g_mutex_init(&self->lock);
    self->cards = g_ptr_array_new_with_free_func(g_free);
    self->watch = attack_watch_new();
    if (!self->watch)
        g_error("Not enough memory");

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    self->list = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->list);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    self->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->stack), self->empty, "empty");
    gtk_stack_add_named(GTK_STACK(self->stack), scroll, "alerts");
    gtk_stack_add_named(GTK_STACK(self->stack), table_permission_page(), "permission");
    gtk_widget_set_vexpand(self->stack, TRUE);

    self->headline = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->headline), 0);
    gtk_widget_add_css_class(self->headline, "headline");
    self->status = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");

    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(panel, "panel");
    gtk_box_append(GTK_BOX(panel), self->headline);
    gtk_box_append(GTK_BOX(panel), self->status);
    gtk_box_append(GTK_BOX(panel), self->stack);

    GtkWidget *watch = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_box_append(GTK_BOX(watch), build_controls(self, error));
    gtk_box_append(GTK_BOX(watch), panel);
    self->rules = rules_view_new();
    g_signal_connect_swapped(self->rules, "saved", G_CALLBACK(on_rules_saved), self);

    GtkWidget *views = gtk_stack_new();
    gtk_stack_add_titled(GTK_STACK(views), watch, "watch", "Live alerts");
    gtk_stack_add_titled(GTK_STACK(views), self->rules, "rules", "Rules");
    GtkWidget *switcher = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(switcher), GTK_STACK(views));
    gtk_widget_remove_css_class(switcher, "linked");
    gtk_widget_add_css_class(switcher, "segments");
    gtk_widget_set_halign(switcher, GTK_ALIGN_START);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(box, 4);
    gtk_widget_set_margin_bottom(box, 16);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_box_append(GTK_BOX(box), switcher);
    gtk_box_append(GTK_BOX(box), views);
    adw_bin_set_child(ADW_BIN(self), box);
    use_rules(self);

    set_running(self, FALSE);
    set_summary(self, 0);
    show_empty(self);
    if (error[0])
        show_message(self, "dialog-warning-symbolic", "No interfaces", error);
}

GtkWidget *alerts_page_new(void)
{
    return g_object_new(ALERTS_TYPE_PAGE, NULL);
}
