/* A "Save report" menu: a web page or a PDF, saved where the user chooses. */
#ifndef REPORT_BUTTON_H
#define REPORT_BUTTON_H

#include "report.h"

#include <adwaita.h>

typedef GBytes *(*ReportMakeFn)(gboolean pdf, gpointer user);
typedef char *(*ReportNameFn)(gpointer user); /* a file name without its ending */
typedef void (*ReportSavedFn)(const char *message, gpointer user);

/* user is the widget that holds the button. It is kept alive while a file is
 * being saved. */
GtkWidget *report_button_new(ReportMakeFn make, ReportNameFn name, ReportSavedFn saved,
                             gpointer user);

#endif
