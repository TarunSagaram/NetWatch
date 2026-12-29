#include "sniffer_page.h"

#include "packet_view.h"
#include "scan_view.h"

struct _SnifferPage {
    AdwBin parent;
    GtkWidget *packets, *scan;
};
G_DEFINE_FINAL_TYPE(SnifferPage, sniffer_page, ADW_TYPE_BIN)

static void on_scan_started(SnifferPage *self, const char *address, guint first, guint last)
{
    scan_view_begin(SCAN_VIEW(self->scan), address, first, last);
}

static void on_scan_finished(SnifferPage *self)
{
    scan_view_end(SCAN_VIEW(self->scan));
}

void sniffer_page_follow_scans(SnifferPage *self, ScannerPage *scanner)
{
    g_signal_connect_object(scanner, "scan-started", G_CALLBACK(on_scan_started), self,
                            G_CONNECT_SWAPPED);
    g_signal_connect_object(scanner, "scan-finished", G_CALLBACK(on_scan_finished), self,
                            G_CONNECT_SWAPPED);
}

void sniffer_page_set_narrow(SnifferPage *self, gboolean narrow)
{
    packet_view_set_narrow(PACKET_VIEW(self->packets), narrow);
    scan_view_set_narrow(SCAN_VIEW(self->scan), narrow);
}

static void sniffer_page_class_init(SnifferPageClass *klass) { (void)klass; }

static void sniffer_page_init(SnifferPage *self)
{
    GtkWidget *stack = gtk_stack_new();
    self->packets = packet_view_new();
    self->scan = scan_view_new();
    gtk_stack_add_titled(GTK_STACK(stack), self->packets, "packets", "All packets");
    gtk_stack_add_titled(GTK_STACK(stack), self->scan, "scan", "Your scan");

    GtkWidget *switcher = gtk_stack_switcher_new();
    gtk_stack_switcher_set_stack(GTK_STACK_SWITCHER(switcher), GTK_STACK(stack));
    gtk_widget_remove_css_class(switcher, "linked");
    gtk_widget_add_css_class(switcher, "segments");
    gtk_widget_set_halign(switcher, GTK_ALIGN_START);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_widget_set_margin_top(box, 4);
    gtk_widget_set_margin_bottom(box, 16);
    gtk_widget_set_margin_start(box, 16);
    gtk_widget_set_margin_end(box, 16);
    gtk_box_append(GTK_BOX(box), switcher);
    gtk_box_append(GTK_BOX(box), stack);
    adw_bin_set_child(ADW_BIN(self), box);
}

GtkWidget *sniffer_page_new(void)
{
    return g_object_new(SNIFFER_TYPE_PAGE, NULL);
}
