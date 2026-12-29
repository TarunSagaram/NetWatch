#include "websites_page.h"

#include "certificate_view.h"
#include "site_view.h"

struct _WebsitesPage {
    AdwBin parent;
    GtkWidget *stack, *sites, *certificate;
};
G_DEFINE_FINAL_TYPE(WebsitesPage, websites_page, ADW_TYPE_BIN)

static void on_site_chosen(WebsitesPage *self, const char *name)
{
    gtk_stack_set_visible_child(GTK_STACK(self->stack), self->certificate);
    certificate_view_check(CERTIFICATE_VIEW(self->certificate), name);
}

void websites_page_set_narrow(WebsitesPage *self, gboolean narrow)
{
    site_view_set_narrow(SITE_VIEW(self->sites), narrow);
    certificate_view_set_narrow(CERTIFICATE_VIEW(self->certificate), narrow);
}

static void websites_page_class_init(WebsitesPageClass *klass) { (void)klass; }

static void websites_page_init(WebsitesPage *self)
{
    self->stack = gtk_stack_new();
    self->sites = site_view_new();
    self->certificate = certificate_view_new();
    gtk_stack_add_titled(GTK_STACK(self->stack), self->sites, "sites", "Sites contacted");
    gtk_stack_add_titled(GTK_STACK(self->stack), self->certificate, "certificate",
                         "Certificate check");
    g_signal_connect_object(self->sites, "site-chosen", G_CALLBACK(on_site_chosen), self,
                            G_CONNECT_SWAPPED);

    GtkWidget *switcher = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(switcher), GTK_STACK(self->stack));
    gtk_widget_remove_css_class(switcher, "linked");
    gtk_widget_add_css_class(switcher, "segments");
    gtk_widget_set_halign(switcher, GTK_ALIGN_START);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(box, 4);
    gtk_widget_set_margin_bottom(box, 16);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_box_append(GTK_BOX(box), switcher);
    gtk_box_append(GTK_BOX(box), self->stack);
    adw_bin_set_child(ADW_BIN(self), box);
}

GtkWidget *websites_page_new(void)
{
    return g_object_new(WEBSITES_TYPE_PAGE, NULL);
}
