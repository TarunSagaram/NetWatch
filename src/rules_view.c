#include "rules_view.h"

#include <string.h>

#define CHECK_MS 300 /* after the last key press */
#define PROBLEMS_SHOWN 3

struct _RulesView {
    AdwBin parent;

    GtkWidget *controls, *hint, *save, *examples;
    GtkWidget *headline, *status, *problems, *editor;
    GtkTextBuffer *text;

    char *path, *saved; /* saved is the text in the file */
    char *error;        /* why the file could not be read or written, or NULL */
    guint32 next_sid;
    guint check_id;
};
G_DEFINE_FINAL_TYPE(RulesView, rules_view, ADW_TYPE_BIN)

static guint saved_signal;

static const char welcome[] =
    "# Write one rule per line, or choose Add example to start with one.\n"
    "# Lines that begin with # are notes. Save to put your rules to work.\n";

static const struct {
    const char *label, *rule; /* the rule's number is filled in */
} examples[] = {
    {"Telnet connection",
     "alert tcp any any -> $HOME_NET 23 (msg:\"Telnet connection attempt\"; flags:S; sid:%u; rev:1;)"},
    {"Many SSH connections",
     "alert tcp any any -> $HOME_NET 22 (msg:\"Many SSH connections from one address\"; flags:S; "
     "detection_filter:track by_src, count 5, seconds 60; sid:%u; rev:1;)"},
    {"Unencrypted password",
     "alert tcp any any -> any 80 (msg:\"Password sent without encryption\"; "
     "flow:to_server,established; content:\"password=\"; nocase; sid:%u; rev:1;)"},
    {"Ping",
     "alert icmp any any -> $HOME_NET any (msg:\"Someone sent a ping\"; itype:8; sid:%u; rev:1;)"},
};

static const char help[] =
    "<b>What a rule looks like</b>\n"
    "<tt>alert tcp any any -&gt; $HOME_NET 23 (msg:\"Telnet\"; sid:1000001;)</tt>\n"
    "Warn about TCP traffic from any address and port to port 23 at home.\n\n"
    "<b>The part of Snort's language that works here</b>\n"
    "• <b>Action:</b> alert. NetWatch only warns and never blocks.\n"
    "• <b>Protocol:</b> tcp, udp, icmp, ip\n"
    "• <b>Addresses and ports:</b> any, 192.168.1.0/24, 1:1024, lists in [ ], ! for "
    "everything but, and the directions -&gt; and &lt;&gt;\n"
    "• <b>Text in a packet:</b> content with nocase, offset, depth, distance, within\n"
    "• <b>Packet details:</b> dsize, flags, flow, itype, icode\n"
    "• <b>How often:</b> detection_filter, threshold\n"
    "• <b>Variables:</b> var, ipvar, portvar. $HOME_NET is every private address unless you set it.\n"
    "• <b>Names and notes:</b> msg and sid. rev, gid, priority, classtype, reference and metadata "
    "are allowed but change nothing.\n\n"
    "<b>What does not work</b>\n"
    "Everything else, such as pcre, byte_test and the http options. A rule that uses them is "
    "skipped and listed as a problem.\n"
    "Each packet is checked by itself, so text that is split over two packets is missed. "
    "flow only knows connections that began while Alerts was watching. "
    "Encrypted text cannot be read.";

static char *get_text(RulesView *self)
{
    GtkTextIter start, end;
    gtk_text_buffer_get_bounds(self->text, &start, &end);
    return gtk_text_buffer_get_text(self->text, &start, &end, FALSE);
}

static RuleSet *read_rules(const char *text)
{
    RuleSet *set = rules_read(text);
    if (!set)
        g_error("Not enough memory");
    return set;
}

RuleSet *rules_view_read(RulesView *self)
{
    return read_rules(self->saved);
}

/* Lists the first problems and underlines all of them in the text. */
static void show_problems(RulesView *self, const RuleSet *set)
{
    GtkTextIter start, end;
    GString *text = g_string_new(NULL);
    size_t n = rules_problem_count(set);

    gtk_text_buffer_get_bounds(self->text, &start, &end);
    gtk_text_buffer_remove_tag_by_name(self->text, "problem", &start, &end);
    for (size_t i = 0; i < n; i++) {
        const RuleProblem *p = rules_problem(set, i);
        gtk_text_buffer_get_iter_at_line(self->text, &start, p->line - 1);
        end = start;
        if (!gtk_text_iter_ends_line(&end))
            gtk_text_iter_forward_to_line_end(&end);
        gtk_text_buffer_apply_tag_by_name(self->text, "problem", &start, &end);
        if (i < PROBLEMS_SHOWN)
            g_string_append_printf(text, "%sLine %d: %s", i ? "\n" : "", p->line, p->text);
    }
    if (n > PROBLEMS_SHOWN)
        g_string_append_printf(text, "\nAnd %d more, underlined above.", (int)(n - PROBLEMS_SHOWN));
    gtk_label_set_text(GTK_LABEL(self->problems), text->str);
    gtk_widget_set_visible(self->problems, n > 0);
    g_string_free(text, TRUE);
}

/* Brings everything around the text in line with it. */
static void check(RulesView *self)
{
    char *text = get_text(self);
    RuleSet *set = read_rules(text);
    unsigned rules = (unsigned)rules_count(set), skipped = (unsigned)rules_problem_count(set);
    gboolean changed = strcmp(text, self->saved) != 0;

    g_clear_handle_id(&self->check_id, g_source_remove);
    self->next_sid = rules_next_sid(set);
    show_problems(self, set);

    char *line = rules ? g_strdup_printf("%u rule%s", rules, rules == 1 ? "" : "s")
                       : g_strdup("No rules yet");
    gtk_label_set_text(GTK_LABEL(self->headline), line);
    g_free(line);

    GString *status = g_string_new(self->error ? self->error
                                   : changed   ? "Not saved yet"
                                   : rules     ? "Saved, and checked while Alerts is watching"
                                               : "Your rules are checked next to the built-in alerts");
    if (skipped)
        g_string_append_printf(status, " · %u line%s skipped", skipped, skipped == 1 ? "" : "s");
    gtk_label_set_text(GTK_LABEL(self->status), status->str);
    g_string_free(status, TRUE);
    gtk_widget_set_sensitive(self->save, changed);
    rules_free(set);
    g_free(text);
}

static gboolean on_check(gpointer data)
{
    RulesView *self = data;
    self->check_id = 0; /* returning G_SOURCE_REMOVE removes it */
    check(self);
    return G_SOURCE_REMOVE;
}

static void on_changed(RulesView *self)
{
    g_clear_handle_id(&self->check_id, g_source_remove);
    self->check_id = g_timeout_add(CHECK_MS, on_check, self);
    gtk_widget_set_sensitive(self->save, TRUE);
}

static void on_save(RulesView *self)
{
    char *text = get_text(self), *folder = g_path_get_dirname(self->path);
    GError *error = NULL;

    g_clear_pointer(&self->error, g_free);
    g_mkdir_with_parents(folder, 0700); /* if this fails, so does the next step */
    if (g_file_set_contents(self->path, text, -1, &error)) {
        g_free(self->saved);
        self->saved = text;
        text = NULL;
    } else {
        self->error = g_strdup_printf("Not saved: %s", error->message);
        g_error_free(error);
    }
    check(self);
    if (!text)
        g_signal_emit(self, saved_signal, 0);
    g_free(text);
    g_free(folder);
}

static void load(RulesView *self)
{
    char *text = NULL;
    GError *error = NULL;

    self->path = g_build_filename(g_get_user_config_dir(), "netwatch", "local.rules", NULL);
    if (g_file_get_contents(self->path, &text, NULL, &error)) {
        self->saved = g_utf8_make_valid(text, -1);
    } else {
        self->saved = g_strdup(welcome);
        if (!g_error_matches(error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
            self->error = g_strdup_printf("Your saved rules could not be read: %s", error->message);
        g_error_free(error);
    }
    g_free(text);
    gtk_text_buffer_set_text(self->text, self->saved, -1);
    gtk_text_buffer_set_enable_undo(self->text, FALSE); /* so that undo stops here */
    gtk_text_buffer_set_enable_undo(self->text, TRUE);
}

static void on_example(GtkWidget *button, RulesView *self)
{
    guint index = GPOINTER_TO_UINT(g_object_get_data(G_OBJECT(button), "example"));
    GtkTextIter end;

    check(self); /* the next free number may have changed just now */
    char *number = g_strdup_printf("%u", self->next_sid);
    char **parts = g_strsplit(examples[index].rule, "%u", 2);
    char *rule = g_strjoinv(number, parts);

    gtk_text_buffer_begin_user_action(self->text);
    gtk_text_buffer_get_end_iter(self->text, &end);
    if (!gtk_text_iter_starts_line(&end))
        gtk_text_buffer_insert(self->text, &end, "\n", 1);
    gtk_text_buffer_insert(self->text, &end, rule, -1);
    gtk_text_buffer_insert(self->text, &end, "\n", 1);
    gtk_text_buffer_end_user_action(self->text);
    gtk_text_buffer_place_cursor(self->text, &end);
    gtk_text_view_scroll_mark_onscreen(GTK_TEXT_VIEW(self->editor),
                                       gtk_text_buffer_get_insert(self->text));
    gtk_menu_button_popdown(GTK_MENU_BUTTON(self->examples));
    check(self);
    g_free(rule);
    g_strfreev(parts);
    g_free(number);
}

void rules_view_set_narrow(RulesView *self, gboolean narrow)
{
    gtk_orientable_set_orientation(GTK_ORIENTABLE(self->controls),
                                   narrow ? GTK_ORIENTATION_VERTICAL : GTK_ORIENTATION_HORIZONTAL);
    gtk_widget_set_visible(self->hint, !narrow);
    gtk_widget_set_hexpand(self->save, narrow);
}

/* ---- Layout ---- */

static GtkWidget *build_examples(RulesView *self)
{
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    for (guint i = 0; i < G_N_ELEMENTS(examples); i++) {
        GtkWidget *button = gtk_button_new_with_label(examples[i].label);
        gtk_widget_add_css_class(button, "flat");
        g_object_set_data(G_OBJECT(button), "example", GUINT_TO_POINTER(i));
        g_signal_connect(button, "clicked", G_CALLBACK(on_example), self);
        gtk_box_append(GTK_BOX(box), button);
    }
    GtkWidget *popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(popover), box);
    self->examples = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(self->examples), "Add example");
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(self->examples), popover);
    gtk_widget_add_css_class(self->examples, "rule-menu");
    return self->examples;
}

static GtkWidget *build_help(void)
{
    GtkWidget *label = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(label), help);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_xalign(GTK_LABEL(label), 0);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 66);
    gtk_widget_set_margin_top(label, 8);
    gtk_widget_set_margin_bottom(label, 8);
    gtk_widget_set_margin_start(label, 8);
    gtk_widget_set_margin_end(label, 14); /* clear of the scroll bar */

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), label);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(scroll), TRUE);
    gtk_scrolled_window_set_max_content_height(GTK_SCROLLED_WINDOW(scroll), 420);
    GtkWidget *popover = gtk_popover_new();
    gtk_popover_set_child(GTK_POPOVER(popover), scroll);

    GtkWidget *button = gtk_menu_button_new();
    gtk_menu_button_set_label(GTK_MENU_BUTTON(button), "What works");
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(button), popover);
    gtk_widget_add_css_class(button, "rule-menu");
    gtk_widget_set_tooltip_text(button, "The part of Snort's rule language that NetWatch reads");
    return button;
}

static GtkWidget *build_controls(RulesView *self)
{
    self->hint = gtk_label_new("Your own alerts, in Snort's rule language");
    gtk_label_set_xalign(GTK_LABEL(self->hint), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->hint), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->hint, "dim-label");
    gtk_widget_set_hexpand(self->hint, TRUE);
    gtk_widget_set_margin_start(self->hint, 14);

    GtkWidget *menus = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_append(GTK_BOX(menus), build_help());
    gtk_box_append(GTK_BOX(menus), build_examples(self));
    gtk_box_set_homogeneous(GTK_BOX(menus), TRUE);

    self->save = gtk_button_new_with_label("Save");
    gtk_widget_add_css_class(self->save, "suggested-action");
    gtk_widget_add_css_class(self->save, "run");
    g_signal_connect_swapped(self->save, "clicked", G_CALLBACK(on_save), self);

    self->controls = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_widget_add_css_class(self->controls, "command-bar");
    gtk_box_append(GTK_BOX(self->controls), self->hint);
    gtk_box_append(GTK_BOX(self->controls), menus);
    gtk_box_append(GTK_BOX(self->controls), self->save);
    return self->controls;
}

static GtkWidget *build_editor(RulesView *self)
{
    self->text = gtk_text_buffer_new(NULL);
    gtk_text_buffer_create_tag(self->text, "problem", "underline", PANGO_UNDERLINE_ERROR, NULL);
    self->editor = gtk_text_view_new_with_buffer(self->text);
    gtk_text_view_set_monospace(GTK_TEXT_VIEW(self->editor), TRUE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(self->editor), GTK_WRAP_WORD_CHAR);
    gtk_text_view_set_pixels_below_lines(GTK_TEXT_VIEW(self->editor), 6);
    gtk_text_view_set_accepts_tab(GTK_TEXT_VIEW(self->editor), FALSE); /* Tab moves on */
    gtk_accessible_update_property(GTK_ACCESSIBLE(self->editor), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Detection rules", -1);
    gtk_widget_add_css_class(self->editor, "hex");

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), self->editor);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_NEVER,
                                   GTK_POLICY_AUTOMATIC);
    gtk_widget_add_css_class(scroll, "finding");
    gtk_widget_set_vexpand(scroll, TRUE);
    return scroll;
}

static void rules_view_dispose(GObject *object)
{
    RulesView *self = RULES_VIEW(object);
    g_clear_handle_id(&self->check_id, g_source_remove);
    if (self->text)
        g_signal_handlers_disconnect_by_data(self->text, self);
    g_clear_object(&self->text);
    G_OBJECT_CLASS(rules_view_parent_class)->dispose(object);
}

static void rules_view_finalize(GObject *object)
{
    RulesView *self = RULES_VIEW(object);
    g_free(self->path);
    g_free(self->saved);
    g_free(self->error);
    G_OBJECT_CLASS(rules_view_parent_class)->finalize(object);
}

static void rules_view_class_init(RulesViewClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = rules_view_dispose;
    G_OBJECT_CLASS(klass)->finalize = rules_view_finalize;
    saved_signal = g_signal_new("saved", RULES_TYPE_VIEW, G_SIGNAL_RUN_LAST, 0, NULL, NULL, NULL,
                                G_TYPE_NONE, 0);
}

static void rules_view_init(RulesView *self)
{
    self->headline = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->headline), 0);
    gtk_widget_add_css_class(self->headline, "headline");
    self->status = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->status), 0);
    gtk_label_set_ellipsize(GTK_LABEL(self->status), PANGO_ELLIPSIZE_END);
    gtk_widget_add_css_class(self->status, "dim-label");
    self->problems = gtk_label_new(NULL);
    gtk_label_set_xalign(GTK_LABEL(self->problems), 0);
    gtk_label_set_wrap(GTK_LABEL(self->problems), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(self->problems), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_selectable(GTK_LABEL(self->problems), TRUE);
    gtk_widget_add_css_class(self->problems, "finding");
    gtk_widget_add_css_class(self->problems, "caution");

    GtkWidget *panel = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_add_css_class(panel, "panel");
    gtk_box_append(GTK_BOX(panel), self->headline);
    gtk_box_append(GTK_BOX(panel), self->status);
    gtk_box_append(GTK_BOX(panel), build_editor(self));
    gtk_box_append(GTK_BOX(panel), self->problems);

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 14);
    gtk_box_append(GTK_BOX(box), build_controls(self));
    gtk_box_append(GTK_BOX(box), panel);
    adw_bin_set_child(ADW_BIN(self), box);

    load(self);
    g_signal_connect_swapped(self->text, "changed", G_CALLBACK(on_changed), self);
    check(self);
}

GtkWidget *rules_view_new(void)
{
    return g_object_new(RULES_TYPE_VIEW, NULL);
}
