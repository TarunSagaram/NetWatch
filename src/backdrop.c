#include "backdrop.h"

struct _Backdrop {
    GtkWidget parent;
    GtkWidget *child;
    /* The finished picture. It is only drawn again for another size or theme. */
    GskRenderNode *picture;
    int width, height;
    gboolean dark;
};
G_DEFINE_FINAL_TYPE(Backdrop, backdrop, GTK_TYPE_WIDGET)

typedef struct {
    double r, g, b;
} Color;

typedef struct {
    Color top, middle, horizon; /* the sky */
    Color far, near;            /* the two rows of buildings */
    Color window;
    double window_alpha;
    Color signs[2];
    double sign_alpha;
} Scene;

static const Scene NIGHT = {
    .top = { 0.027, 0.035, 0.063 }, .middle = { 0.043, 0.055, 0.106 },
    .horizon = { 0.165, 0.082, 0.227 },
    .far = { 0.063, 0.071, 0.133 }, .near = { 0.027, 0.035, 0.067 },
    .window = { 0.78, 0.86, 1 }, .window_alpha = 0.15,
    .signs = { { 0.10, 0.83, 0.90 }, { 1, 0.24, 0.52 } }, .sign_alpha = 0.24,
};
static const Scene DAY = {
    .top = { 0.925, 0.945, 0.976 }, .middle = { 0.945, 0.945, 0.973 },
    .horizon = { 0.984, 0.914, 0.945 },
    .far = { 0.882, 0.902, 0.949 }, .near = { 0.824, 0.855, 0.918 },
    .window = { 1, 1, 1 }, .window_alpha = 0.55,
    .signs = { { 0, 0.55, 0.64 }, { 0.80, 0.12, 0.40 } }, .sign_alpha = 0.15,
};

static void set_color(cairo_t *cr, const Color *c, double alpha)
{
    cairo_set_source_rgba(cr, c->r, c->g, c->b, alpha);
}

static void draw_sky(cairo_t *cr, const Scene *scene, int h)
{
    const struct { double at; const Color *color; } stops[] = {
        { 0, &scene->top }, { 0.5, &scene->middle }, { 1, &scene->horizon },
    };
    cairo_pattern_t *sky = cairo_pattern_create_linear(0, 0, 0, h);
    for (guint i = 0; i < G_N_ELEMENTS(stops); i++)
        cairo_pattern_add_color_stop_rgb(sky, stops[i].at, stops[i].color->r,
                                         stops[i].color->g, stops[i].color->b);
    cairo_set_source(cr, sky);
    cairo_paint(cr);
    cairo_pattern_destroy(sky);
}

/* A thin neon strip down the side of a building, with a soft glow around it. */
static void draw_sign(cairo_t *cr, const Color *color, double alpha, double x, double y,
                      double height)
{
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    for (int spread = 12; spread >= 0; spread--) {
        set_color(cr, color, spread ? alpha * 0.045 : alpha);
        cairo_set_line_width(cr, 1.5 + spread * 2.5);
        cairo_move_to(cr, x, y);
        cairo_line_to(cr, x, y + height);
        cairo_stroke(cr);
    }
}

/* One row of buildings. The seed is fixed, so the city always looks the same. */
static void draw_row(cairo_t *cr, const Scene *scene, gboolean near, int w, int h)
{
    GRand *random = g_rand_new_with_seed(near ? 20 : 77);
    double lowest = near ? 0.10 : 0.24, highest = near ? 0.34 : 0.56;
    int count = 0, n_signs = 0;
    double signs[16][3]; /* x, y, height */

    for (double x = -10; x < w; count++) {
        double width = g_rand_double_range(random, 38, near ? 92 : 74);
        double height = h * g_rand_double_range(random, lowest, highest);
        double top = h - height;
        set_color(cr, near ? &scene->near : &scene->far, 1);
        cairo_rectangle(cr, x, top, width + 1, height);
        if (g_rand_int_range(random, 0, 4) == 0) /* an antenna */
            cairo_rectangle(cr, x + width / 2, top - 22, 1.5, 22);
        cairo_fill(cr);

        /* Few windows are lit, which keeps the picture calm. */
        set_color(cr, &scene->window, near ? scene->window_alpha : scene->window_alpha * 0.6);
        for (double wy = top + 10; wy < h - 6; wy += 11)
            for (double wx = x + 7; wx < x + width - 7; wx += 9)
                if (g_rand_int_range(random, 0, 20) == 0)
                    cairo_rectangle(cr, wx, wy, 3, 4);
        cairo_fill(cr);

        if (near && count % 6 == 2 && n_signs < (int)G_N_ELEMENTS(signs)) {
            signs[n_signs][0] = x + width - 8;
            signs[n_signs][1] = top + 14;
            signs[n_signs++][2] = MIN(38, height * 0.4);
        }
        x += width + (g_rand_int_range(random, 0, 3) == 0 ? 10 : 0);
    }
    /* On top of all buildings, because the light falls on the ones beside it. */
    for (int i = 0; i < n_signs; i++)
        draw_sign(cr, &scene->signs[i % 2], scene->sign_alpha, signs[i][0], signs[i][1],
                  signs[i][2]);
    g_rand_free(random);
}

static GskRenderNode *draw_picture(int w, int h, gboolean dark)
{
    const Scene *scene = dark ? &NIGHT : &DAY;
    GskRenderNode *node = gsk_cairo_node_new(&GRAPHENE_RECT_INIT(0, 0, w, h));
    cairo_t *cr = gsk_cairo_node_get_draw_context(node);
    draw_sky(cr, scene, h);
    draw_row(cr, scene, FALSE, w, h);
    draw_row(cr, scene, TRUE, w, h);
    cairo_destroy(cr);
    return node;
}

static void backdrop_snapshot(GtkWidget *widget, GtkSnapshot *snapshot)
{
    Backdrop *self = BACK_DROP(widget);
    int w = gtk_widget_get_width(widget), h = gtk_widget_get_height(widget);
    gboolean dark = adw_style_manager_get_dark(adw_style_manager_get_default());

    if (w > 0 && h > 0) {
        if (!self->picture || w != self->width || h != self->height || dark != self->dark) {
            g_clear_pointer(&self->picture, gsk_render_node_unref);
            self->picture = draw_picture(w, h, dark);
            self->width = w;
            self->height = h;
            self->dark = dark;
        }
        gtk_snapshot_append_node(snapshot, self->picture);
    }
    GTK_WIDGET_CLASS(backdrop_parent_class)->snapshot(widget, snapshot);
}

static void on_theme_changed(GtkWidget *self)
{
    gtk_widget_queue_draw(self);
}

static void backdrop_dispose(GObject *object)
{
    Backdrop *self = BACK_DROP(object);
    g_clear_pointer(&self->child, gtk_widget_unparent);
    g_clear_pointer(&self->picture, gsk_render_node_unref);
    G_OBJECT_CLASS(backdrop_parent_class)->dispose(object);
}

static void backdrop_class_init(BackdropClass *klass)
{
    G_OBJECT_CLASS(klass)->dispose = backdrop_dispose;
    GTK_WIDGET_CLASS(klass)->snapshot = backdrop_snapshot;
    gtk_widget_class_set_layout_manager_type(GTK_WIDGET_CLASS(klass), GTK_TYPE_BIN_LAYOUT);
}

static void backdrop_init(Backdrop *self)
{
    g_signal_connect_object(adw_style_manager_get_default(), "notify::dark",
                            G_CALLBACK(on_theme_changed), self, G_CONNECT_SWAPPED);
}

GtkWidget *backdrop_new(GtkWidget *child)
{
    Backdrop *self = g_object_new(BACKDROP_TYPE, NULL);
    self->child = child;
    gtk_widget_set_parent(child, GTK_WIDGET(self));
    return GTK_WIDGET(self);
}
