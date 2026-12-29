#ifndef THEME_H
#define THEME_H

#include <adwaita.h>

/* Uses the mode that was chosen last, or dark. */
void theme_load(void);

/* Switches between light and dark mode, and remembers the choice. */
GtkWidget *theme_button_new(void);

#endif
