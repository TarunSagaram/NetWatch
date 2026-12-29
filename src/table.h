/* Small helpers shared by the sniffer page's two tables. */
#ifndef TABLE_H
#define TABLE_H

#include <adwaita.h>

/* Writes the text of one cell. */
typedef void (*TableText)(gpointer row, char *text, gsize size);

/* Returns the CSS class that colours a cell, or NULL. */
typedef const char *(*TableColor)(gpointer row);

typedef struct {
    const char *title;
    TableText text;
    TableColor color;      /* may be NULL */
    const char *css_class; /* always applied; may be NULL */
    gboolean expand;
} TableColumn;

/* The column must outlive the view, so declare it static. A row object that has
 * a "changed" signal has its visible cells redrawn when it is emitted. */
GtkColumnViewColumn *table_add_column(GtkColumnView *view, const TableColumn *column);

/* A status message such as "nothing here yet". text is plain, not markup. */
void table_set_status(AdwStatusPage *page, const char *icon, const char *title,
                      const char *text);

/* A page explaining how to allow capturing, with a command to copy. */
GtkWidget *table_permission_page(void);

#endif
