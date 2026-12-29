#include "certificate_view.h"

#include "site_check.h"
#include "table.h"

struct _CertificateView {
    AdwBin parent;
    GtkWidget *controls, *entry, *button;
    GtkWidget *stack, *empty;
    GtkWidget *results, *columns; /* built anew for each report */
    gboolean narrow;
    GCancellable *cancel; /* set while a check is running */
};
G_DEFINE_FINAL_TYPE(CertificateView, certificate_view, ADW_TYPE_BIN)

/* ---- Showing a report ---- */

static GtkWidget *add_label(GtkWidget *box, const char *text, const char *css_class)
{
    char *valid = g_utf8_make_valid(text, -1); /* certificates can hold anything */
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

static GtkWidget *add_panel(GtkWidget *box, const char *title)
{
    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(panel, "panel");
    gtk_widget_set_hexpand(panel, TRUE);
    if (title)
        add_label(panel, title, "panel-title");
    gtk_box_append(GTK_BOX(box), panel);
    return panel;
}

static void add_finding(GtkWidget *box, const Finding *finding)
{
    static const struct {
        const char *icon, *css_class;
    } looks[] = {
        [FINDING_BAD] = {"dialog-warning-symbolic", "bad"},
        [FINDING_WARNING] = {"dialog-warning-symbolic", "caution"},
        [FINDING_NOTE] = {"dialog-information-symbolic", "note"},
        [FINDING_GOOD] = {"object-select-symbolic", "good"},
    };
    GtkWidget *card = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_widget_add_css_class(card, "finding");
    gtk_widget_add_css_class(card, looks[finding->level].css_class);
    GtkWidget *icon = gtk_image_new_from_icon_name(looks[finding->level].icon);
    gtk_widget_set_valign(icon, GTK_ALIGN_START);
    gtk_box_append(GTK_BOX(card), icon);
    GtkWidget *text = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_hexpand(text, TRUE);
    add_label(text, finding->title, "heading");
    add_label(text, finding->detail, NULL);
    gtk_box_append(GTK_BOX(card), text);
    gtk_box_append(GTK_BOX(box), card);
}

static void add_verdict(GtkWidget *box, const SiteReport *report, const Finding *findings, int n)
{
    int bad = 0, warnings = 0;
    for (int i = 0; i < n; i++) {
        bad += findings[i].level == FINDING_BAD;
        warnings += findings[i].level == FINDING_WARNING;
    }
    GtkWidget *headline =
        add_label(box, bad ? "Not safe" : warnings ? "Could be safer" : "Looks safe", "headline");
    if (bad)
        gtk_widget_add_css_class(headline, "found");
    else if (!warnings)
        gtk_widget_add_css_class(headline, "good");

    GString *text = g_string_new(report->host);
    if (report->port != 443)
        g_string_append_printf(text, ", port %u", report->port);
    g_string_append_printf(text, " · %s", report->address);
    if (bad)
        g_string_append_printf(text, " · %d serious problem%s", bad, bad == 1 ? "" : "s");
    if (warnings)
        g_string_append_printf(text, " · %d warning%s", warnings, warnings == 1 ? "" : "s");
    add_label(box, text->str, "dim-label");
    g_string_free(text, TRUE);
}

static void add_fact(GtkWidget *box, const char *name, const char *value)
{
    GtkWidget *fact = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(add_label(fact, name, "caption"), "dim-label");
    GtkWidget *label = add_label(fact, value[0] ? value : "Not given", NULL);
    gtk_label_set_selectable(GTK_LABEL(label), TRUE);
    gtk_box_append(GTK_BOX(box), fact);
}

static char *format_day(gint64 time)
{
    GDateTime *when = g_date_time_new_from_unix_local(time);
    char *day = when ? g_date_time_format(when, "%-d %B %Y") : NULL;
    g_clear_pointer(&when, g_date_time_unref);
    return day ? day : g_strdup("an unknown date");
}

static void add_certificate(GtkWidget *box, const SiteReport *report)
{
    const Certificate *c = &report->certificate;
    char *from = format_day(c->not_before), *to = format_day(c->not_after);

    char *text = g_strdup_printf("%s to %s", from, to);
    add_fact(box, "Valid", text);
    g_free(text);
    double used = (double)(report->checked - c->not_before) / (double)(c->not_after - c->not_before);
    GtkWidget *bar = gtk_progress_bar_new();
    gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(bar), CLAMP(used, 0, 1));
    gtk_widget_set_tooltip_text(bar, "How much of its lifetime has passed");
    gtk_accessible_update_property(GTK_ACCESSIBLE(bar), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "How much of its lifetime has passed", -1);
    gtk_box_append(GTK_BOX(box), bar);

    add_fact(box, "Issued to", c->subject);
    add_fact(box, "Issued by", c->issuer);
    /* A certificate for hundreds of sites would push the rest away. */
    gboolean more = c->n_names > 0 && strlen(c->names) > 120;
    text = more ? g_strdup_printf("%.120s… (%u in all)", c->names, c->n_names)
                : g_strdup(c->names);
    add_fact(box, "Covers", text);
    g_free(text);
    add_fact(box, "Key", c->key);
    add_fact(box, "Signature", c->signature);
    g_free(from);
    g_free(to);
}

static void add_version(GtkWidget *box, const char *name, TlsAnswer answer, const char *look)
{
    const char *said = answer == ANSWER_YES ? "accepted" : answer == ANSWER_NO ? "refused" : "?";
    char *text = g_strdup_printf("%s %s", name, said);
    GtkWidget *label = gtk_label_new(text);
    g_free(text);
    gtk_widget_add_css_class(label, "version");
    gtk_widget_add_css_class(label, answer == ANSWER_YES ? look : "off");
    gtk_flow_box_append(GTK_FLOW_BOX(box), label);
}

static GtkWidget *add_versions(GtkWidget *box, const char *title)
{
    gtk_widget_add_css_class(add_label(box, title, "caption"), "dim-label");
    GtkWidget *flow = gtk_flow_box_new();
    gtk_flow_box_set_selection_mode(GTK_FLOW_BOX(flow), GTK_SELECTION_NONE);
    gtk_flow_box_set_max_children_per_line(GTK_FLOW_BOX(flow), 3);
    gtk_flow_box_set_row_spacing(GTK_FLOW_BOX(flow), 6);
    gtk_flow_box_set_column_spacing(GTK_FLOW_BOX(flow), 6);
    gtk_box_append(GTK_BOX(box), flow);
    return flow;
}

static void add_encryption(GtkWidget *box, const SiteReport *report)
{
    const TlsAnswer *a = report->offers;
    GtkWidget *versions = add_versions(box, "Versions, newest first");
    add_version(versions, "TLS 1.3", a[OFFER_TLS13], "good");
    add_version(versions, "TLS 1.2", a[OFFER_TLS12], "good");
    add_version(versions, "TLS 1.1", a[OFFER_TLS11], "caution");
    add_version(versions, "TLS 1.0", a[OFFER_TLS10], "caution");
    add_version(versions, "SSL 3.0", a[OFFER_SSL3], "bad");
    GtkWidget *weak = add_versions(box, "Weak ciphers, which should all be refused");
    add_version(weak, "Triple DES", a[OFFER_3DES], "caution");
    add_version(weak, "RC4", a[OFFER_RC4], "bad");
    add_version(weak, "Broken", a[OFFER_BROKEN], "bad");
    if (report->dh_bits > 0) {
        char *text = g_strdup_printf("%u-bit Diffie-Hellman numbers", report->dh_bits);
        add_fact(box, "Key exchange", text);
        g_free(text);
    }
}

static void show_report(CertificateView *self, const SiteReport *report)
{
    Finding findings[MAX_FINDINGS];
    int n = site_report_judge(report, findings);
    GtkWidget *old, *panel = NULL;

    while ((old = gtk_widget_get_first_child(self->results)))
        gtk_box_remove(GTK_BOX(self->results), old);
    panel = add_panel(self->results, NULL);
    add_verdict(panel, report, findings, n);
    for (int i = 0; i < n; i++)
        add_finding(panel, &findings[i]);

    self->columns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 14);
    gtk_box_append(GTK_BOX(self->results), self->columns);
    if (report->has_certificate) {
        gtk_box_set_homogeneous(GTK_BOX(self->columns), TRUE);
        add_certificate(add_panel(self->columns, "Certificate"), report);
    }
    panel = add_panel(self->columns, "Encryption");
    add_encryption(panel, report);
    gtk_widget_add_css_class(add_label(panel, "Based on what the server accepted when offered one "
                                              "kind at a time. Whether the certificate was "
                                              "withdrawn is not looked up.", "caption"),
                             "dim-label");
    certificate_view_set_narrow(self, self->narrow);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "results");
}

/* ---- Running a check ---- */

typedef struct {
    char *host;
    guint16 port;
} Request;

static void request_free(gpointer data)
{
    Request *request = data;
    g_free(request->host);
    g_free(request);
}

static void run_check(GTask *task, gpointer source, gpointer data, GCancellable *cancel)
{
    (void)source;
    const Request *request = data;
    GError *error = NULL;
    SiteReport *report = site_check_run(request->host, request->port, cancel, &error);
    if (report)
        g_task_return_pointer(task, report, (GDestroyNotify)site_report_free);
    else
        g_task_return_error(task, error);
}

static void show_message(CertificateView *self, const char *icon, const char *title,
                         const char *text)
{
    table_set_status(ADW_STATUS_PAGE(self->empty), icon, title, text);
    gtk_stack_set_visible_child_name(GTK_STACK(self->stack), "empty");
}

static void on_checked(GObject *source, GAsyncResult *result, gpointer data)
{
    (void)data;
    CertificateView *self = CERTIFICATE_VIEW(source);
    GError *error = NULL;
    SiteReport *report = g_task_propagate_pointer(G_TASK(result), &error);

    if (g_error_matches(error, G_IO_ERROR, G_IO_ERROR_CANCELLED)) {
        g_error_free(error); /* a newer check has taken over */
        return;
    }
    g_clear_object(&self->cancel);
    if (report)
        show_report(self, report);
    else
        show_message(self, "dialog-warning-symbolic", "Could not check it", error->message);
    g_clear_error(&error);
    g_clear_pointer(&report, site_report_free);
}

static void start(CertificateView *self)
{
    Request *request = g_new0(Request, 1);
    GError *error = NULL;

    if (self->cancel)
        g_cancellable_cancel(self->cancel);
    g_clear_object(&self->cancel);
    if (!site_check_parse(gtk_editable_get_text(GTK_EDITABLE(self->entry)), &request->host,
                          &request->port, &error)) {
        gtk_widget_add_css_class(self->entry, "error");
        show_message(self, "dialog-question-symbolic", "Which website?", error->message);
        g_error_free(error);
        request_free(request);
        return;
    }
    char *text = g_strdup_printf("Asking %s which kinds of encryption it accepts. A slow "
                                 "server can take half a minute.", request->host);
    show_message(self, "content-loading-symbolic", "Checking", text);
    g_free(text);

    self->cancel = g_cancellable_new();
    GTask *task = g_task_new(self, self->cancel, on_checked, NULL);
    g_task_set_task_data(task, request, request_free);
    g_task_run_in_thread(task, run_check);
    g_object_unref(task);
}

void certificate_view_check(CertificateView *self, const char *site)
{
    gtk_editable_set_text(GTK_EDITABLE(self->entry), site);
    start(self);
}

static void on_changed(CertificateView *self)
{
    gtk_widget_remove_css_class(self->entry, "error");
}

void certificate_view_set_narrow(CertificateView *self, gboolean narrow)
{
    GtkOrientation direction = narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL;
    self->narrow = narrow;
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->controls), direction);
    if (!self->columns)
        return;
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->columns), direction);
    gtk_box_set_homogeneous(GTK_BOX(self->columns), !narrow);
}

/* ---- Layout ---- */

static void certificate_view_dispose(GObject *object)
{
    CertificateView *self = CERTIFICATE_VIEW(object);
    if (self->cancel)
        g_cancellable_cancel(self->cancel);
    g_clear_object(&self->cancel);
    self->columns = NULL;
    G_OBJECT_CLASS(certificate_view_parent_class)->dispose(object);
}

static void certificate_view_class_init(CertificateViewClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = certificate_view_dispose;
}

static void certificate_view_init(CertificateView *self)
{
    self->entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(self->entry), "Website: example.com");
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->entry), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Website", -1);
    gtk_widget_set_hexpand(self->entry, TRUE);
    g_signal_connect_swapped(self->entry, "activate", G_CALLBACK(start), self);
    g_signal_connect_swapped(self->entry, "changed", G_CALLBACK(on_changed), self);
    self->button = gtk_button_new_with_label("Check");
    gtk_widget_add_css_class(self->button, "suggested-action");
    gtk_widget_add_css_class(self->button, "run");
    g_signal_connect_swapped(self->button, "clicked", G_CALLBACK(start), self);
    self->controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(self->controls, "command-bar");
    gtk_box_append(GTK_BOX(self->controls), self->entry);
    gtk_box_append(GTK_BOX(self->controls), self->button);

    self->empty = adw_status_page_new();
    gtk_widget_add_css_class(self->empty, "compact");
    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_add_css_class(panel, "panel");
    gtk_widget_set_vexpand(self->empty, TRUE);
    gtk_box_append(GTK_BOX(panel), self->empty);

    self->results = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->results);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    self->stack = gtk_stack_new();
    gtk_stack_add_named(GTK_STACK(self->stack), panel, "empty");
    gtk_stack_add_named(GTK_STACK(self->stack), scroll, "results");
    gtk_widget_set_vexpand(self->stack, TRUE);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_box_append(GTK_BOX(box), self->controls);
    gtk_box_append(GTK_BOX(box), self->stack);
    adw_bin_set_child(ADW_BIN(self), box);
    show_message(self, "security-high-symbolic", "Is a website secure?",
                 "Checks who vouches for its certificate, when that runs out, and whether it "
                 "accepts weak encryption.");
}

GtkWidget *certificate_view_new(void)
{
    return g_object_new(CERTIFICATE_TYPE_VIEW, NULL);
}
