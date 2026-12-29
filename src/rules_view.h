/* The editor for the user's own detection rules, which it keeps in a file. */
#ifndef RULES_VIEW_H
#define RULES_VIEW_H

#include <adwaita.h>

#include "rules.h"

#define RULES_TYPE_VIEW (rules_view_get_type())
G_DECLARE_FINAL_TYPE(RulesView, rules_view, RULES, VIEW, AdwBin)

/* Emits "saved" when the user has saved the rules. */
GtkWidget *rules_view_new(void);

/* The rules as last saved. The caller frees them with rules_free(). */
RuleSet *rules_view_read(RulesView *view);

void rules_view_set_narrow(RulesView *view, gboolean narrow);

#endif
