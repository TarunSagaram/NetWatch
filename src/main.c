#include "scanner_page.h"

#define APP_ID "io.github.tarunsagaram.PortScanner"

static const char CSS[] =
    ".stat-value { font-size: 1.5em; font-weight: 800; font-feature-settings: 'tnum'; }"
    ".port { font-weight: 700; font-feature-settings: 'tnum'; }"
    ".latency { font-feature-settings: 'tnum'; }"
    ".results { border-radius: 12px; }";

static void on_narrow(AdwBreakpoint *bp, gpointer page)
{
    (void)bp;
    scanner_page_set_narrow(page, TRUE);
}

static void on_wide(AdwBreakpoint *bp, gpointer page)
{
    (void)bp;
    scanner_page_set_narrow(page, FALSE);
}

static void on_activate(GtkApplication *app, gpointer data)
{
    (void)data;
    GtkWindow *existing = gtk_application_get_active_window(app);
    if (existing) {
        gtk_window_present(existing);
        return;
    }

    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_string(css, CSS);
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
                                               GTK_STYLE_PROVIDER(css),
                                               GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(css);

    GtkWidget *window = adw_application_window_new(app);
    gtk_window_set_title(GTK_WINDOW(window), "Port Scanner");
    gtk_window_set_default_size(GTK_WINDOW(window), 960, 640);
    gtk_widget_set_size_request(window, 360, 480);

    /* Each tool is one page of this stack. */
    AdwViewStack *stack = ADW_VIEW_STACK(adw_view_stack_new());
    GtkWidget *scanner = scanner_page_new();
    adw_view_stack_add_titled_with_icon(stack, scanner, "scanner", "Scanner",
                                        "network-wired-symbolic");

    GtkWidget *view = adw_toolbar_view_new();
    adw_toolbar_view_add_top_bar(ADW_TOOLBAR_VIEW(view), adw_header_bar_new());
    adw_toolbar_view_set_content(ADW_TOOLBAR_VIEW(view), GTK_WIDGET(stack));
    adw_application_window_set_content(ADW_APPLICATION_WINDOW(window), view);

    AdwBreakpoint *bp =
        adw_breakpoint_new(adw_breakpoint_condition_parse("max-width: 720px"));
    g_signal_connect_object(bp, "apply", G_CALLBACK(on_narrow), scanner, 0);
    g_signal_connect_object(bp, "unapply", G_CALLBACK(on_wide), scanner, 0);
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
