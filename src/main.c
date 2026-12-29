#include "alerts_page.h"
#include "backdrop.h"
#include "map_page.h"
#include "scanner_page.h"
#include "sniffer_page.h"
#include "theme.h"
#include "websites_page.h"

#define APP_ID "io.github.tarunsagaram.NetWatch"

typedef struct {
    ScannerPage *scanner;
    SnifferPage *sniffer;
    AlertsPage *alerts;
    MapPage *map;
    AdwViewStack *stack;
    WebsitesPage *websites;
    AdwHeaderBar *header;
    AdwViewSwitcher *switcher; /* in the header when wide */
    AdwViewSwitcherBar *bar;   /* at the bottom when narrow */
    GtkWidget *theme;
} Pages;

static void set_narrow(Pages *pages, gboolean narrow)
{
    scanner_page_set_narrow(pages->scanner, narrow);
    sniffer_page_set_narrow(pages->sniffer, narrow);
    alerts_page_set_narrow(pages->alerts, narrow);
    map_page_set_narrow(pages->map, narrow);
    websites_page_set_narrow(pages->websites, narrow);
    adw_header_bar_set_title_widget(pages->header,
                                    narrow ? NULL : GTK_WIDGET(pages->switcher));
    adw_view_switcher_bar_set_reveal(pages->bar, narrow);
    theme_button_set_narrow(pages->theme, narrow);
}

static void on_narrow(AdwBreakpoint *bp, gpointer pages)
{
    (void)bp;
    set_narrow(pages, TRUE);
}

static void on_wide(AdwBreakpoint *bp, gpointer pages)
{
    (void)bp;
    set_narrow(pages, FALSE);
}

/* A device on the map is to be scanned. */
static void on_scan_device(Pages *pages, const char *address)
{
    adw_view_stack_set_visible_child_name(pages->stack, "scanner");
    scanner_page_scan(pages->scanner, address);
}

static void pages_free(gpointer data)
{
    Pages *pages = data;
    g_object_unref(pages->switcher);
    g_free(pages);
}

static void on_activate(GtkApplication *app, gpointer data)
{
    (void)data;
    GtkWindow *existing = gtk_application_get_active_window(app);
    if (existing) {
        gtk_window_present(existing);
        return;
    }

    theme_load();
    GtkWidget *window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "NetWatch");
    gtk_window_set_default_size(GTK_WINDOW(window), 1120, 720);
    gtk_widget_set_size_request(window, 370, 480);

    /* Each tool is one page of this stack. */
    AdwViewStack *stack = ADW_VIEW_STACK(adw_view_stack_new());
    GtkWidget *scanner = scanner_page_new();
    adw_view_stack_add_titled_with_icon(stack, scanner, "scanner", "Scanner",
                                        "network-wired-symbolic");

    GtkWidget *map = map_page_new();
    adw_view_stack_add_titled_with_icon(stack, map, "map", "Map", "network-workgroup-symbolic");

    GtkWidget *sniffer = sniffer_page_new();
    adw_view_stack_add_titled_with_icon(stack, sniffer, "sniffer", "Sniffer",
                                        "network-transmit-receive-symbolic");
    sniffer_page_follow_scans(SNIFFER_PAGE(sniffer), SCANNER_PAGE(scanner));

    GtkWidget *alerts = alerts_page_new();
    alerts_page_set_tab(ALERTS_PAGE(alerts),
                        adw_view_stack_add_titled_with_icon(stack, alerts, "alerts", "Alerts",
                                                            "dialog-warning-symbolic"));
    alerts_page_follow_scans(ALERTS_PAGE(alerts), SCANNER_PAGE(scanner));
    alerts_page_follow_searches(ALERTS_PAGE(alerts), MAP_PAGE(map));

    GtkWidget *websites = websites_page_new();
    adw_view_stack_add_titled_with_icon(stack, websites, "websites", "Websites",
                                        "web-browser-symbolic");

    GtkWidget *header = adw_header_bar_new();
    GtkWidget *theme = theme_button_new();
    adw_header_bar_pack_start(ADW_HEADER_BAR(header), theme);
    GtkWidget *switcher = adw_view_switcher_new();
    adw_view_switcher_set_stack(ADW_VIEW_SWITCHER(switcher), stack);
    adw_view_switcher_set_policy(ADW_VIEW_SWITCHER(switcher), ADW_VIEW_SWITCHER_POLICY_WIDE);
    GtkWidget *bar = adw_view_switcher_bar_new();
    adw_view_switcher_bar_set_stack(ADW_VIEW_SWITCHER_BAR(bar), stack);

    Pages *pages = g_new0(Pages, 1);
    pages->scanner = SCANNER_PAGE(scanner);
    pages->sniffer = SNIFFER_PAGE(sniffer);
    pages->alerts = ALERTS_PAGE(alerts);
    pages->map = MAP_PAGE(map);
    pages->stack = stack;
    g_signal_connect_swapped(map, "scan-device", G_CALLBACK(on_scan_device), pages);
    pages->websites = WEBSITES_PAGE(websites);
    pages->header = ADW_HEADER_BAR(header);
    pages->switcher = g_object_ref_sink(ADW_VIEW_SWITCHER(switcher));
    pages->bar = ADW_VIEW_SWITCHER_BAR(bar);
    pages->theme = theme;
    g_object_set_data_full(G_OBJECT(window), "pages", pages, pages_free);
    set_narrow(pages, FALSE);

    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), header);
    adw_toolbar_view_add_bottom_bar(ADW_TOOLBAR_VIEW(view), bar);
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), GTK_WIDGET(stack));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), backdrop_new(view));

    AdwBreakpoint *bp =
        adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 940px"));
    g_signal_connect(bp, "apply", G_CALLBACK(on_narrow), pages);
    g_signal_connect(bp, "unapply", G_CALLBACK(on_wide), pages);
    adw_application_window_add_breakpoint(ADW_APPLICATION_WINDOW(window), bp);

    gtk_window_present(GTK_WINDOW(window));
}

int main(int argc, char *argv[])
{
    AdwApplication *app = adw_application_new(APP_ID, G_APPLICATION_DEFAULT_FLAGS);
    g_signal_connect(app, "activate", G_CALLBACK(on_activate), NULL);
    int status = g_application_run(G_APPLICATION(app), argc, argv);
    g_object_unref(app);
    return status;
}
