#include "report_button.h"

#include <string.h>

typedef struct {
    ReportMakeFn make;
    ReportNameFn name;
    ReportSavedFn saved;
    gpointer user;
    GtkWidget *popover;
} Menu;

typedef struct {
    ReportSavedFn saved;
    GObject *user;
    GBytes *report;
} Saving;

static void saving_free(Saving *saving)
{
    g_object_unref(saving->user);
    g_bytes_unref(saving->report);
    g_free(saving);
}

/* Inside Windows, the way Windows finds the file is more use. */
static char *path_to_show(GFile *file)
{
    char *path = g_file_get_path(file);
    const char *distro = g_getenv("WSL_DISTRO_NAME");
    char *shown;
    if (!path)
        return g_file_get_uri(file);
    if (!distro)
        return path;
    if (g_str_has_prefix(path, "/mnt/") && path[5] && path[6] == '/')
        shown = g_strdup_printf("%c:%s", g_ascii_toupper(path[5]), path + 6);
    else
        shown = g_strdup_printf("\\\\wsl.localhost\\%s%s", distro, path);
    g_strdelimit(shown, "/", '\\');
    g_free(path);
    return shown;
}

static void on_written(GObject *source, GAsyncResult *result, gpointer data)
{
    Saving *saving = data;
    GError *error = NULL;
    char *message;
    if (g_file_replace_contents_finish(G_FILE(source), result, NULL, &error)) {
        char *path = path_to_show(G_FILE(source));
        message = g_strdup_printf("Report saved to %s", path);
        g_free(path);
    } else {
        message = g_strdup_printf("The report was not saved: %s", error->message);
        g_error_free(error);
    }
    saving->saved(message, saving->user);
    g_free(message);
    saving_free(saving);
}

static void on_chosen(GObject *source, GAsyncResult *result, gpointer data)
{
    Saving *saving = data;
    GError *error = NULL;
    GFile *file = gtk_file_dialog_save_finish(GTK_FILE_DIALOG(source), result, &error);
    if (!file) { /* most often closed without choosing */
        if (!g_error_matches(error, GTK_DIALOG_ERROR, GTK_DIALOG_ERROR_DISMISSED) &&
            !g_error_matches(error, GTK_DIALOG_ERROR, GTK_DIALOG_ERROR_CANCELLED))
            saving->saved(error->message, saving->user);
        g_error_free(error);
        saving_free(saving);
        return;
    }
    g_file_replace_contents_bytes_async(file, saving->report, NULL, FALSE, G_FILE_CREATE_PRIVATE,
                                        NULL, on_written, saving);
    g_object_unref(file);
}

static void save(GtkWidget *button, gboolean pdf)
{
    Menu *menu = g_object_get_data(G_OBJECT(button), "menu");
    Saving *saving = g_new0(Saving, 1);
    saving->saved = menu->saved;
    saving->user = g_object_ref(menu->user);
    /* Made now, so that it holds what is on screen even if a new scan starts. */
    saving->report = menu->make(pdf, menu->user);

    char *name = menu->name(menu->user);
    char *file = g_strconcat(name, pdf ? ".pdf" : ".html", NULL);
    g_strdelimit(file, "/\\:*?\"<>|", '-');
    GtkFileDialog *dialog = gtk_file_dialog_new();
    gtk_file_dialog_set_title(dialog, "Save report");
    gtk_file_dialog_set_initial_name(dialog, file);
    gtk_popover_popdown(GTK_POPOVER(menu->popover));
    gtk_file_dialog_save(dialog, GTK_WINDOW(gtk_widget_get_root(button)), NULL, on_chosen, saving);
    g_object_unref(dialog);
    g_free(file);
    g_free(name);
}

static void on_html(GtkWidget *button) { save(button, FALSE); }
static void on_pdf(GtkWidget *button) { save(button, TRUE); }

static void add_choice(GtkWidget *box, Menu *menu, const char *label, GCallback on_click)
{
    GtkWidget *button = gtk_button_new_with_label(label);
    gtk_widget_add_css_class(button, "flat");
    g_object_set_data(G_OBJECT(button), "menu", menu);
    g_signal_connect(button, "clicked", on_click, NULL);
    gtk_box_append(GTK_BOX(box), button);
}

GtkWidget *report_button_new(ReportMakeFn make, ReportNameFn name, ReportSavedFn saved,
                             gpointer user)
{
    Menu *menu = g_new0(Menu, 1);
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    *menu = (Menu){ make, name, saved, user, gtk_popover_new() };
    add_choice(box, menu, "Web page (HTML)", G_CALLBACK(on_html));
    add_choice(box, menu, "PDF document", G_CALLBACK(on_pdf));
    gtk_popover_set_child(GTK_POPOVER(menu->popover), box);

    GtkWidget *button = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(button), "Save report");
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(button), menu->popover);
    gtk_widget_set_tooltip_text(button, "Save this scan with a risk rating");
    g_object_set_data_full(G_OBJECT(button), "menu", menu, g_free);
    return button;
}
