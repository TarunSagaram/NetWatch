#include "flaw_view.h"

#include "nvd.h"

/* Enough to act on. The rest are the least pressing, and one click away. */
#define MAX_SHOWN 100

const char *flaw_view_severity_class(Severity severity)
{
    static const char *const CLASSES[] = { "severity-none", "severity-low", "severity-medium",
                                           "severity-high", "severity-critical" };
    return CLASSES[severity];
}

static GtkWidget *add_label(GtkWidget *box, const char *text, const char *css_class)
{
    char *valid = g_utf8_make_valid(text, -1);
    GtkWidget *label = gtk_label_new(valid);
    g_free(valid);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    if (css_class)
        gtk_widget_add_css_class(label, css_class);
    gtk_box_append(GTK_BOX(box), label);
    return label;
}

static void on_link_opened(GObject *launcher, GAsyncResult *result, gpointer data)
{
    GtkWidget *button = data;
    if (!gtk_uri_launcher_launch_finish(GTK_URI_LAUNCHER(launcher), result, NULL)) {
        /* No browser here, as in a plain WSL: let the user paste it elsewhere. */
        gdk_clipboard_set_text(gtk_widget_get_clipboard(button),
                               gtk_uri_launcher_get_uri(GTK_URI_LAUNCHER(launcher)));
        gtk_button_set_label(GTK_BUTTON(button), "Link copied");
    }
    g_object_unref(button);
}

static void on_link(GtkButton *button, gpointer data)
{
    (void)data;
    char *uri = g_strconcat("https://nvd.nist.gov/vuln/detail/",
                            gtk_widget_get_name(GTK_WIDGET(button)), NULL);
    GtkUriLauncher *launcher = gtk_uri_launcher_new(uri);
    gtk_uri_launcher_launch(launcher, GTK_WINDOW(gtk_widget_get_root(GTK_WIDGET(button))),
                            NULL, on_link_opened, g_object_ref(button));
    g_object_unref(launcher);
    g_free(uri);
}

static GtkWidget *flaw_card(const Flaw *flaw, gboolean name_software)
{
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    gtk_widget_add_css_class(card, "flaw");

    GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    char *score = flaw->score > 0
        ? g_strdup_printf("%.1f %s", flaw->score, severity_name(flaw->severity))
        : g_strdup(severity_name(flaw->severity));
    GtkWidget *badge = gtk_label_new(score);
    g_free(score);
    gtk_widget_add_css_class(badge, "badge");
    gtk_widget_add_css_class(badge, flaw_view_severity_class(flaw->severity));
    gtk_widget_set_valign(badge, GTK_ALIGN_CENTER);

    GtkWidget *link = gtk_button_new_with_label(flaw->id);
    gtk_widget_set_name(link, flaw->id);
    gtk_widget_add_css_class(link, "flat");
    gtk_widget_add_css_class(link, "flaw-link");
    gtk_widget_set_tooltip_text(link, "Open the full record in a browser");
    g_signal_connect(link, "clicked", G_CALLBACK(on_link), NULL);
    gtk_box_append(GTK_BOX(top), badge);
    gtk_box_append(GTK_BOX(top), link);
    gtk_box_append(GTK_BOX(card), top);

    if (flaw->exploited)
        add_label(card, "Used in real attacks", "exploited");
    if (flaw->conditional)
        add_label(card, "Only affects some setups", "conditional");
    if (name_software)
        add_label(card, flaw->software, "caption-heading");
    GtkWidget *summary = add_label(card, flaw->summary, NULL);
    gtk_label_set_lines(GTK_LABEL(summary), 4);
    gtk_label_set_ellipsize(GTK_LABEL(summary), PANGO_ELLIPSIZE_END);
    return card;
}

static void add_flaws(GtkWidget *box, const PortCheck *check)
{
    const FlawList *flaws = &check->flaws;
    size_t certain = flaws_unconditional(flaws), some = flaws->count - certain;
    char *text = certain == 1 ? g_strdup("1 known flaw")
               : certain > 1 ? g_strdup_printf("%zu known flaws", certain)
               : g_strdup("No known flaws");
    add_label(box, text, "panel-title");
    g_free(text);

    if (flaws->count == 0) {
        add_label(box, "The database lists none for this version. That is a good sign, not a "
                       "guarantee.", "dim-label");
        return;
    }
    if (check->service.distro)
        text = g_strdup_printf("These are listed for this version. %s often fixes flaws "
                               "without changing the version number, so some may already be "
                               "fixed. Installing the latest updates there settles it.",
                               check->service.distro);
    else
        text = g_strdup("These are listed for this version. Whether one applies can depend on "
                        "how the program is set up. Updating it is the usual fix.");
    add_label(box, text, "dim-label");
    g_free(text);

    if (some > 0) {
        text = g_strdup_printf("%zu more only affect%s some setups. %s at the end.", some,
                               some == 1 ? "s" : "", some == 1 ? "It is" : "They are");
        add_label(box, text, "dim-label");
        g_free(text);
    }

    for (size_t i = 0; i < flaws->count && i < MAX_SHOWN; i++)
        gtk_box_append(GTK_BOX(box),
                       flaw_card(&flaws->items[i], check->service.n_software > 1));
    if (flaws->count > MAX_SHOWN) {
        text = g_strdup_printf("Showing the %d most pressing.", MAX_SHOWN);
        add_label(box, text, "dim-label");
        g_free(text);
    }
}

GtkWidget *flaw_view_new(const PortCheck *check, const char *usual, double latency_ms)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    char name[80] = "";

    if (check)
        service_describe(&check->service, name, sizeof name);
    add_label(box, name[0] ? name : "Unknown service", "stat-value");

    GString *facts = g_string_new(NULL);
    if (check && check->service.n_software > 0)
        g_string_append_printf(facts, "%s%s · ", check->service.protocol,
                               check->service.tls ? " over TLS" : "");
    g_string_append_printf(facts, "answered in %.2f ms", latency_ms);
    if (!name[0] && usual[0])
        g_string_append_printf(facts, " · this port number is usually %s", usual);
    add_label(box, facts->str, "dim-label");
    g_string_free(facts, TRUE);

    for (int i = 1; check && i < check->service.n_software; i++) {
        char also[80];
        software_describe(&check->service.software[i], also, sizeof also);
        char *text = g_strdup_printf("With %s", also);
        add_label(box, text, NULL);
        g_free(text);
    }

    if (!check) {
        add_label(box, "This port was not checked for known flaws.", NULL);
    } else if (check->state == CHECK_LOOKING_UP) {
        add_label(box, "Looking up known flaws…", NULL);
    } else if (check->state == CHECK_FAILED) {
        add_label(box, "Couldn't look up known flaws", "panel-title");
        add_label(box, check->error, NULL);
    } else if (check->state == CHECK_NO_VERSION) {
        add_label(box, "Can't check for known flaws", "panel-title");
        add_label(box, name[0] ? "It doesn't show a version that can be looked up."
                               : "It didn't say which program it is.", NULL);
    } else {
        add_flaws(box, check);
    }
    gtk_widget_add_css_class(add_label(box, NVD_NOTICE, "caption"), "dim-label");
    return box;
}
