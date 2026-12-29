#include "theme.h"

#include <glib/gstdio.h>

#define GROUP "window"
#define KEY "theme"

static char *settings_path(void)
{
    return g_build_filename(g_get_user_config_dir(), "netwatch", "settings.ini", NULL);
}

static void use(gboolean dark)
{
    adw_style_manager_set_color_scheme(adw_style_manager_get_default(),
                                       dark ? ADW_COLOR_SCHEME_FORCE_DARK
                                            : ADW_COLOR_SCHEME_FORCE_LIGHT);
}

void theme_load(void)
{
    char *path = settings_path();
    GKeyFile *file = g_key_file_new();
    g_key_file_load_from_file(file, path, G_KEY_FILE_NONE, NULL);
    char *theme = g_key_file_get_string(file, GROUP, KEY, NULL);
    use(g_strcmp0(theme, "light") != 0);
    g_free(theme);
    g_key_file_free(file);
    g_free(path);
}

static void save(gboolean dark)
{
    char *path = settings_path(), *folder = g_path_get_dirname(path);
    GKeyFile *file = g_key_file_new();
    GError *error = NULL;
    g_key_file_load_from_file(file, path, G_KEY_FILE_KEEP_COMMENTS, NULL);
    g_key_file_set_string(file, GROUP, KEY, dark ? "dark" : "light");
    g_mkdir_with_parents(folder, 0700);
    /* The switch itself worked, so failing to remember it is only worth a warning. */
    if (!g_key_file_save_to_file(file, path, &error)) {
        g_warning("Could not remember the theme: %s", error->message);
        g_error_free(error);
    }
    g_key_file_free(file);
    g_free(folder);
    g_free(path);
}

static void on_clicked(void)
{
    gboolean dark = !adw_style_manager_get_dark(adw_style_manager_get_default());
    use(dark);
    save(dark);
}

/* Shows what a press leads to. */
static void update(GtkButton *button)
{
    gboolean dark = adw_style_manager_get_dark(adw_style_manager_get_default());
    const char *text = dark ? "Switch to light mode" : "Switch to dark mode";
    gtk_button_set_icon_name(button, dark ? "weather-clear-symbolic"
                                          : "weather-clear-night-symbolic");
    gtk_widget_set_tooltip_text(GTK_WIDGET(button), text);
    gtk_accessible_update_property(GTK_ACCESSIBLE(button), GTK_ACCESSIBLE_PROPERTY_LABEL, text,
                                   -1);
}

GtkWidget *theme_button_new(void)
{
    GtkWidget *button = gtk_button_new();
    gtk_widget_add_css_class(button, "theme");
    g_signal_connect(button, "clicked", G_CALLBACK(on_clicked), NULL);
    g_signal_connect_object(adw_style_manager_get_default(), "notify::dark", G_CALLBACK(update),
                            button, G_CONNECT_SWAPPED);
    update(GTK_BUTTON(button));
    return button;
}
