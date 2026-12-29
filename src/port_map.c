#include "port_map.h"

#include "scanner.h"

#include <math.h>
#include <string.h>

#define N_PORTS 65536
#define MIN_PITCH 13.0 /* distance between tiles, in pixels */
#define MAX_PITCH 40.0
#define SETTLE_US 700000 /* how long a new result stays highlighted */

struct _PortMap {
    GtkWidget parent;
    guint first, last;
    /* By port number. Allocated apart: a GObject may not exceed 64 KB. */
    guint8 *states;
    gint64 *changed_us;
    gint64 last_change_us;
    guint tick_id;
};
G_DEFINE_FINAL_TYPE(PortMap, port_map, GTK_TYPE_WIDGET)

typedef struct {
    int columns, rows;
    guint tiles;
    double pitch, x, y;
} Grid;

typedef struct {
    guint from, to; /* ports, inclusive */
    guint open, closed, filtered, failed, pending;
    gint64 changed_us;
} Tile;

typedef struct {
    GdkRGBA pending, closed, fresh, open, filtered;
} Palette;

static const Palette LIGHT = {
    .pending = { 0.086, 0.106, 0.173, 0.28 },
    .closed = { 0.702, 0.745, 0.839, 1 },
    .fresh = { 0, 0.486, 0.569, 1 },
    .open = { 0.690, 0.063, 0.314, 1 },
    .filtered = { 0.435, 0.298, 0, 1 },
};
static const Palette DARK = {
    .pending = { 0.91, 0.93, 0.97, 0.26 },
    .closed = { 0.200, 0.243, 0.376, 1 },
    .fresh = { 0.435, 0.902, 0.949, 1 },
    .open = { 1, 0.416, 0.612, 1 },
    .filtered = { 0.941, 0.765, 0.384, 1 },
};

/* Uses the largest tiles that fit the whole range. When even the smallest do
 * not, several ports share a tile. */
static Grid layout(PortMap *self)
{
    Grid g = { 0 };
    double w = gtk_widget_get_width(GTK_WIDGET(self));
    double h = gtk_widget_get_height(GTK_WIDGET(self));
    guint ports = self->last - self->first + 1;

    for (g.pitch = MAX_PITCH; g.pitch > MIN_PITCH; g.pitch -= 0.5)
        if (floor(w / g.pitch) * floor(h / g.pitch) >= ports)
            break;
    g.columns = MAX(1, (int)(w / g.pitch));
    g.rows = MAX(1, (int)(h / g.pitch));
    g.tiles = MIN(ports, (guint)(g.columns * g.rows));
    /* Spread the leftover width so the map reaches both edges. */
    if (g.tiles > (guint)g.columns)
        g.pitch = MIN(w / g.columns, h / g.rows);
    g.x = g.tiles > (guint)g.columns ? (w - g.columns * g.pitch) / 2 : 0;
    return g;
}

static Tile tile_at(PortMap *self, const Grid *g, guint index)
{
    guint64 ports = self->last - self->first + 1;
    Tile t = { .from = self->first + index * ports / g->tiles,
               .to = self->first + (index + 1) * ports / g->tiles - 1 };

    for (guint p = t.from; p <= t.to; p++) {
        switch (self->states[p]) {
        case PORT_OPEN: t.open++; break;
        case PORT_CLOSED: t.closed++; break;
        case PORT_FILTERED: t.filtered++; break;
        case PORT_FAILED: t.failed++; break;
        default: t.pending++; break;
        }
        t.changed_us = MAX(t.changed_us, self->changed_us[p]);
    }
    return t;
}

static GdkRGBA mix(const GdkRGBA *a, const GdkRGBA *b, float t)
{
    return (GdkRGBA){ a->red + (b->red - a->red) * t, a->green + (b->green - a->green) * t,
                      a->blue + (b->blue - a->blue) * t,
                      a->alpha + (b->alpha - a->alpha) * t };
}

static void draw_square(cairo_t *cr, double cx, double cy, double size, double radius)
{
    double x = cx - size / 2, y = cy - size / 2;
    radius = MIN(radius, size / 2);
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + size - radius, y + radius, radius, -G_PI_2, 0);
    cairo_arc(cr, x + size - radius, y + size - radius, radius, 0, G_PI_2);
    cairo_arc(cr, x + radius, y + size - radius, radius, G_PI_2, G_PI);
    cairo_arc(cr, x + radius, y + radius, radius, G_PI, 1.5 * G_PI);
    cairo_close_path(cr);
}

static void draw_glow(cairo_t *cr, const GdkRGBA *color, double cx, double cy, double radius)
{
    cairo_pattern_t *glow = cairo_pattern_create_radial(cx, cy, 0, cx, cy, radius);
    cairo_pattern_add_color_stop_rgba(glow, 0, color->red, color->green, color->blue, 0.5);
    cairo_pattern_add_color_stop_rgba(glow, 1, color->red, color->green, color->blue, 0);
    cairo_set_source(cr, glow);
    cairo_arc(cr, cx, cy, radius, 0, 2 * G_PI);
    cairo_fill(cr);
    cairo_pattern_destroy(glow);
}

/* States differ in shape and size as well as color. */
static void draw_tile(cairo_t *cr, const Palette *pal, const Tile *t, double cx,
                      double cy, double pitch, double age)
{
    double full = pitch * 0.84;

    if (t->open > 0) {
        double pop = 1 - age;
        if (pop > 0) {
            GdkRGBA ring = pal->open;
            ring.alpha = pop * 0.55;
            gdk_cairo_set_source_rgba(cr, &ring);
            cairo_set_line_width(cr, 2);
            cairo_arc(cr, cx, cy, full * (0.6 + 1.6 * age), 0, 2 * G_PI);
            cairo_stroke(cr);
        }
        draw_glow(cr, &pal->open, cx, cy, pitch * 1.2);
        gdk_cairo_set_source_rgba(cr, &pal->open);
        draw_square(cr, cx, cy, full * (1 + 0.35 * pop), pitch * 0.18);
        cairo_fill(cr);
    } else if (t->pending > 0 && t->closed + t->filtered + t->failed == 0) {
        gdk_cairo_set_source_rgba(cr, &pal->pending);
        cairo_arc(cr, cx, cy, MAX(1.3, pitch * 0.11), 0, 2 * G_PI);
        cairo_fill(cr);
    } else if (t->filtered + t->failed > t->closed) {
        gdk_cairo_set_source_rgba(cr, &pal->filtered);
        cairo_set_line_width(cr, 1.5);
        draw_square(cr, cx, cy, full * 0.62, pitch * 0.18);
        cairo_stroke(cr);
    } else {
        GdkRGBA color = mix(&pal->fresh, &pal->closed, age);
        gdk_cairo_set_source_rgba(cr, &color);
        draw_square(cr, cx, cy, full * (0.72 + 0.2 * (1 - age)), pitch * 0.12);
        cairo_fill(cr);
    }
}

static gboolean animations_enabled(PortMap *self)
{
    gboolean enabled;
    g_object_get(gtk_widget_get_settings(GTK_WIDGET(self)), "gtk-enable-animations",
                 &enabled, NULL);
    return enabled;
}

static void port_map_snapshot(GtkWidget *widget, GtkSnapshot *snapshot)
{
    PortMap *self = PORT_MAP(widget);
    int w = gtk_widget_get_width(widget), h = gtk_widget_get_height(widget);
    if (w < 1 || h < 1)
        return;

    const Palette *pal =
        adw_style_manager_get_dark(adw_style_manager_get_default()) ? &DARK : &LIGHT;
    Grid g = layout(self);
    gint64 now = g_get_monotonic_time();
    gboolean animate = animations_enabled(self);
    float room = (float)ceil(g.pitch * 2); /* for the glow and ring of tiles at the edge */
    cairo_t *cr = gtk_snapshot_append_cairo(
        snapshot, &GRAPHENE_RECT_INIT(-room, -room, w + 2 * room, h + 2 * room));

    /* Open ports go on top, because their glow and ring overlap the neighbours. */
    for (int pass = 0; pass < 2; pass++) {
        for (guint i = 0; i < g.tiles; i++) {
            Tile t = tile_at(self, &g, i);
            if ((t.open > 0) != (pass == 1))
                continue;
            double age = animate
                ? CLAMP((now - t.changed_us) / (double)SETTLE_US, 0, 1) : 1;
            draw_tile(cr, pal, &t, g.x + (i % g.columns + 0.5) * g.pitch,
                      (i / g.columns + 0.5) * g.pitch, g.pitch, age);
        }
    }
    cairo_destroy(cr);
}

static gboolean on_tick(GtkWidget *widget, GdkFrameClock *clock, gpointer data)
{
    (void)clock;
    (void)data;
    PortMap *self = PORT_MAP(widget);
    gtk_widget_queue_draw(widget);
    if (g_get_monotonic_time() - self->last_change_us <= SETTLE_US)
        return G_SOURCE_CONTINUE;
    self->tick_id = 0;
    return G_SOURCE_REMOVE;
}

void port_map_reset(PortMap *self, guint16 first, guint16 last)
{
    self->first = first;
    self->last = last;
    memset(self->states, PORT_PENDING, N_PORTS * sizeof *self->states);
    memset(self->changed_us, 0, N_PORTS * sizeof *self->changed_us);
    gtk_widget_queue_draw(GTK_WIDGET(self));
}

void port_map_update(PortMap *self, const guint8 *states)
{
    gint64 now = g_get_monotonic_time();
    gboolean changed = FALSE;

    for (guint p = self->first; p <= self->last; p++) {
        if (self->states[p] != states[p]) {
            self->states[p] = states[p];
            self->changed_us[p] = now;
            changed = TRUE;
        }
    }
    if (!changed)
        return;
    self->last_change_us = now;
    gtk_widget_queue_draw(GTK_WIDGET(self));
    if (self->tick_id == 0 && animations_enabled(self))
        self->tick_id = gtk_widget_add_tick_callback(GTK_WIDGET(self), on_tick, NULL, NULL);
}

static gboolean port_map_query_tooltip(GtkWidget *widget, int x, int y, gboolean keyboard,
                                       GtkTooltip *tooltip)
{
    PortMap *self = PORT_MAP(widget);
    Grid g = layout(self);
    int column = (int)floor((x - g.x) / g.pitch), row = (int)(y / g.pitch);
    if (keyboard || column < 0 || column >= g.columns ||
        (guint)(row * g.columns + column) >= g.tiles)
        return FALSE;

    Tile t = tile_at(self, &g, row * g.columns + column);
    GString *text = g_string_new(NULL);
    if (t.from == t.to)
        g_string_append_printf(text, "Port %u", t.from);
    else
        g_string_append_printf(text, "Ports %u–%u", t.from, t.to);
    const struct { guint count; const char *name; } parts[] = {
        { t.open, "open" }, { t.closed, "closed" }, { t.filtered, "filtered" },
        { t.failed, "could not be tested" }, { t.pending, "not checked" },
    };
    const char *separator = ": ";
    for (guint i = 0; i < G_N_ELEMENTS(parts); i++) {
        if (parts[i].count == 0)
            continue;
        g_string_append(text, separator);
        if (t.from != t.to)
            g_string_append_printf(text, "%u ", parts[i].count);
        g_string_append(text, parts[i].name);
        separator = ", ";
    }
    gtk_tooltip_set_text(tooltip, text->str);
    g_string_free(text, TRUE);
    return TRUE;
}

static void on_theme_changed(GtkWidget *self)
{
    gtk_widget_queue_draw(self);
}

static void port_map_finalize(GObject *object)
{
    PortMap *self = PORT_MAP(object);
    g_free(self->states);
    g_free(self->changed_us);
    G_OBJECT_CLASS(port_map_parent_class)->finalize(object);
}

static void port_map_class_init(PortMapClass *klass)
{
    G_OBJECT_CLASS(klass)->finalize = port_map_finalize;
    GTK_WIDGET_CLASS(klass)->snapshot = port_map_snapshot;
    GTK_WIDGET_CLASS(klass)->query_tooltip = port_map_query_tooltip;
    gtk_widget_class_set_accessible_role(GTK_WIDGET_CLASS(klass), GTK_ACCESSIBLE_ROLE_IMG);
}

static void port_map_init(PortMap *self)
{
    self->states = g_new(guint8, N_PORTS);
    self->changed_us = g_new(gint64, N_PORTS);
    port_map_reset(self, 1, 1024);
    gtk_widget_set_has_tooltip(GTK_WIDGET(self), TRUE);
    gtk_accessible_update_property(GTK_ACCESSIBLE(self), GTK_ACCESSIBLE_PROPERTY_LABEL,
                                   "Map of the scanned ports", -1);
    g_signal_connect_object(adw_style_manager_get_default(), "notify::dark",
                            G_CALLBACK(on_theme_changed), self, G_CONNECT_SWAPPED);
}

GtkWidget *port_map_new(void)
{
    return g_object_new(PORT_TYPE_MAP, NULL);
}
