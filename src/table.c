#include "table.h"

static void update_cell(GtkListItem *item, const TableColumn *column)
{
    gpointer row = gtk_list_item_get_item(item);
    GtkWidget *label = gtk_list_item_get_child(item);
    const char *old = g_object_get_data(G_OBJECT(label), "color");
    const char *color = column->color ? column->color(row) : NULL;
    char text[256] = "";

    column->text(row, text, sizeof text);
    gtk_label_set_text(GTK_LABEL(label), text);
    if (old != color) {
        if (old)
            gtk_widget_remove_css_class(label, old);
        if (color)
            gtk_widget_add_css_class(label, color);
        g_object_set_data(G_OBJECT(label), "color", (gpointer)color);
    }
}

static void on_setup(GtkSignalListItemFactory *factory, GtkListItem *item, gpointer data)
{
    (void)factory;
    const TableColumn *column = data;
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_widget_set_margin_top(label, 4);
    gtk_widget_set_margin_bottom(label, 4);
    if (column->css_class)
        gtk_widget_add_css_class(label, column->css_class);
    gtk_list_item_set_child(item, label);
}

static void on_row_changed(gpointer row, GtkListItem *item)
{
    (void)row;
    update_cell(item, g_object_get_data(G_OBJECT(item), "column"));
}

static void on_bind(GtkSignalListItemFactory *factory, GtkListItem *item, gpointer data)
{
    (void)factory;
    gpointer row = gtk_list_item_get_item(item);
    update_cell(item, data);
    if (g_signal_lookup("changed", G_OBJECT_TYPE(row))) {
        g_object_set_data(G_OBJECT(item), "column", data);
        g_signal_connect(row, "changed", G_CALLBACK(on_row_changed), item);
    }
}

static void on_unbind(GtkSignalListItemFactory *factory, GtkListItem *item, gpointer data)
{
    (void)factory;
    (void)data;
    g_signal_handlers_disconnect_by_func(gtk_list_item_get_item(item), on_row_changed, item);
}

GtkColumnViewColumn *table_add_column(GtkColumnView *view, const TableColumn *column)
{
    GtkListItemFactory *factory = gtk_signal_list_item_factory_new();
    g_signal_connect(factory, "setup", G_CALLBACK(on_setup), (gpointer)column);
    g_signal_connect(factory, "bind", G_CALLBACK(on_bind), (gpointer)column);
    g_signal_connect(factory, "unbind", G_CALLBACK(on_unbind), NULL);
    GtkColumnViewColumn *result = gtk_column_view_column_new(column->title, factory);
    gtk_column_view_column_set_expand(result, column->expand);
    gtk_column_view_append_column(view, result);
    g_object_unref(result); /* the view keeps it */
    return result;
}

void table_set_status(AdwStatusPage *page, const char *icon, const char *title, const char *text)
{
    char *escaped = g_markup_escape_text(text, -1);
    adw_status_page_set_icon_name(page, icon);
    adw_status_page_set_title(page, title);
    adw_status_page_set_description(page, escaped);
    g_free(escaped);
}

#ifdef _WIN32
GtkWidget *table_permission_page(void)
{
    GtkWidget *page = adw_status_page_new();
    gtk_widget_add_css_class(page, "compact");
    table_set_status(ADW_STATUS_PAGE(page), "channel-secure-symbolic", "Capturing needs Npcap",
                     "Windows can only read network traffic with the free Npcap driver. Install "
                     "it, leave the option that restricts it to administrators off, and try "
                     "again. The scanner works without it.");
    GtkWidget *link = gtk_link_button_new_with_label("https://npcap.com/#download", "Get Npcap");
    gtk_widget_set_halign(link, GTK_ALIGN_CENTER);
    adw_status_page_set_child(ADW_STATUS_PAGE(page), link);
    return page;
}
#else
static void on_copy(GtkButton *button, gpointer command)
{
    gdk_clipboard_set_text(gtk_widget_get_clipboard(GTK_WIDGET(button)), command);
    gtk_button_set_label(button, "Copied");
}

GtkWidget *table_permission_page(void)
{
    char *program = g_file_read_link("/proc/self/exe", NULL);
    char *quoted = g_shell_quote(program ? program : "netwatch");
    char *command = g_strdup_printf("sudo setcap cap_net_raw+ep %s", quoted);

    GtkWidget *page = adw_status_page_new();
    gtk_widget_add_css_class(page, "compact");
    table_set_status(ADW_STATUS_PAGE(page), "channel-secure-symbolic",
                     "Capturing needs permission",
                     "Linux only lets trusted programs read network traffic. Run this once in a "
                     "terminal, then restart the app. It lets anyone who can run this copy of "
                     "the app capture traffic. The scanner works without it.");

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    GtkWidget *label = gtk_label_new(command);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_widget_add_css_class(label, "monospace");
    GtkWidget *button = gtk_button_new_with_label("Copy command");
    gtk_widget_add_css_class(button, "pill");
    gtk_widget_set_halign(button, GTK_ALIGN_CENTER);
    g_signal_connect_data(button, "clicked", G_CALLBACK(on_copy), g_strdup(command),
                          (GClosureNotify)(void (*)(void))g_free, 0);
    gtk_box_append(GTK_BOX(box), label);
    gtk_box_append(GTK_BOX(box), button);
    adw_status_page_set_child(ADW_STATUS_PAGE(page), box);

    g_free(command);
    g_free(quoted);
    g_free(program);
    return page;
}
#endif
