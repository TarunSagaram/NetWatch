#ifndef BACKDROP_H
#define BACKDROP_H

#include <adwaita.h>

#define BACKDROP_TYPE (backdrop_get_type())
G_DECLARE_FINAL_TYPE(Backdrop, backdrop, BACK, DROP, GtkWidget)

/* A city skyline behind everything in the window: at night in the dark theme, on a
 * hazy day in the light one. It is blurred behind each "panel" and "command-bar". */
GtkWidget *backdrop_new(GtkWidget *child);

#endif
